# pqc-ready

A Claude plugin that makes post-quantum readiness a default. With it loaded,
Claude applies post-quantum cryptography (PQC) practice whenever work touches
TLS, SSH, VPNs, certificates, tokens, key exchange, signatures, key management
or blockchain keys, whether or not you mention quantum computers.

It is modelled on the public guide
[Post-Quantum Cryptography, Explained](https://pqc101.com/) by Dr. Alvaro
Cintas, rewritten as working instructions for Claude and extended with
standards detail, per-stack configuration and a code scanner.

Facts were checked on 2026-12-05. See "Keeping it current" below.

## What is in it

```
pqc-ready-skill/
├── .claude-plugin/
│   ├── plugin.json            plugin manifest
│   └── marketplace.json       lets Claude Code install from this repository
├── skills/pqc-ready/
│   ├── SKILL.md               the rules Claude applies, and when
│   ├── references/
│   │   ├── algorithms.md              what breaks, replacements, sizes, how to choose
│   │   ├── stack-recipes.md           OpenSSL, nginx, Go, Java, Node, Python, Rust, SSH, VPN, JWT...
│   │   ├── migration-playbook.md      inventory format, prioritization, phased plan, agility, vendor questions
│   │   ├── standards-and-deadlines.md NIST IR 8547, CNSA 2.0, recent events, how to read "X is broken" news
│   │   ├── bitcoin-and-blockchain.md  exposure and proposals
│   │   └── glossary.md                plain-language terms
│   └── scripts/pqc_scan.py    crypto inventory scanner (Python 3.8+, no dependencies)
├── package.sh                 rebuilds dist/pqc-ready.plugin and dist/pqc-ready.skill
└── README.md
```

## What Claude does differently

- Uses hybrid key exchange (X25519 + ML-KEM-768) instead of classical-only.
- Chooses ML-DSA or hash-based signatures deliberately, and says when a
  classical signature is being kept for compatibility.
- Insists on TLS 1.3, AES-256 and no hand-rolled crypto.
- Designs for crypto-agility: algorithms from configuration, versioned
  ciphertexts and signatures, no fixed-size key or signature fields.
- Runs an inventory and writes a prioritized migration plan on request.
- Checks current library support and deadlines instead of quoting from memory.

## Install

The repository is both the plugin and a one-plugin marketplace:
https://github.com/tistaharahap/pqc-ready-skill

### Claude Code

Add the repository as a marketplace, then install the plugin:

```bash
claude plugin marketplace add tistaharahap/pqc-ready-skill
claude plugin install pqc-ready@pqc-ready-skill
```

Or, inside a Claude Code session:

```
/plugin marketplace add tistaharahap/pqc-ready-skill
/plugin install pqc-ready@pqc-ready-skill
```

To pick up new versions later:

```bash
claude plugin marketplace update pqc-ready-skill
```

To make it available to everyone working in a project, add this to the
project's `.claude/settings.json`:

```json
{
  "extraKnownMarketplaces": {
    "pqc-ready-skill": {
      "source": { "source": "github", "repo": "tistaharahap/pqc-ready-skill" }
    }
  },
  "enabledPlugins": {
    "pqc-ready@pqc-ready-skill": true
  }
}
```

#### Skill only, without the plugin system

```bash
git clone https://github.com/tistaharahap/pqc-ready-skill.git ~/codes/pqc-ready-skill
mkdir -p ~/.claude/skills
ln -s ~/codes/pqc-ready-skill/skills/pqc-ready ~/.claude/skills/pqc-ready
```

`git pull` in the clone updates the skill.

### Claude desktop app and claude.ai

Clone the repository and build the bundles:

```bash
git clone https://github.com/tistaharahap/pqc-ready-skill.git
cd pqc-ready-skill && ./package.sh
```

- `dist/pqc-ready.skill`: add it as a skill in Claude (where your plan and
  organization allow custom skills). A skill saved to your account is
  available across your Claude sessions.
- `dist/pqc-ready.plugin`: the full plugin, for the desktop app.

### Working on the plugin locally

From a clone, install straight from the working copy instead of GitHub:

```bash
claude plugin marketplace add ./pqc-ready-skill
claude plugin install pqc-ready@pqc-ready-skill
```

## Use

Claude loads the skill by itself when the task involves cryptography. You can
also ask directly:

- "Review this repo for post-quantum readiness."
- "Make this nginx config PQC-ready."
- "Write a PQC migration plan for our platform; our data must stay
  confidential for ten years."
- "Is ML-KEM still safe after the latest lattice result?"
- "Explain harvest-now-decrypt-later to my board."

In Claude Code the skill can be invoked as `/pqc-ready:pqc-ready`.

## The scanner

```bash
python3 skills/pqc-ready/scripts/pqc_scan.py /path/to/repo               # markdown report
python3 skills/pqc-ready/scripts/pqc_scan.py /path/to/repo --format json -o cbom.json
python3 skills/pqc-ready/scripts/pqc_scan.py /path/to/repo --fail-on critical   # CI gate
```

Severity scale:

| Level | Meaning |
|---|---|
| critical | Classical-only key establishment or public-key encryption. Exposed to harvest-now-decrypt-later. |
| high | Quantum-vulnerable signatures and keys; TLS that cannot reach 1.3. |
| medium | Legacy or pre-standard crypto (MD5, SHA-1, 3DES, draft Kyber hybrids, TLS 1.2 suites). |
| low | AES-128, fixed-size key/signature fields. |
| info | Post-quantum algorithms already present. |

It matches names in source and config. It cannot see what libraries negotiate
by default, what your CDN or load balancer does, or what vendors ship. Use it
as the source-code part of an inventory and verify the rest at runtime; the
commands are in `references/stack-recipes.md`.

CI example (GitHub Actions), scanning the repository the workflow runs in:

```yaml
- uses: actions/checkout@v4
- uses: actions/checkout@v4
  with:
    repository: tistaharahap/pqc-ready-skill
    path: .pqc-ready
- name: PQC gate
  run: python3 .pqc-ready/skills/pqc-ready/scripts/pqc_scan.py . --exclude '.pqc-ready/*' --fail-on critical
```

## Keeping it current

This field moves quickly. The files most likely to go stale:

- `references/standards-and-deadlines.md`: dates, mandates, standard status.
- `references/stack-recipes.md`: library versions and defaults.

Each carries its check date, and the skill tells Claude to verify
version-specific and deadline claims before relying on them. Review both files
every few months, or ask Claude to "refresh the pqc-ready references against
current sources".

## Limits

This is engineering guidance, not a security assessment of your systems and
not compliance advice. For regulated, safety-critical or high-value systems,
have a qualified cryptographer review the result.

## Credits

- Dr. Alvaro Cintas, [pqc101.com](https://pqc101.com/), for the guide this
  skill is modelled on. The text here is original wording; visit the site for
  the illustrated, interactive version.
- NIST, NSA, the OpenSSH and OpenSSL projects, and Open Quantum Safe for the
  primary material referenced throughout.
