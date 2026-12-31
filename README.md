# pqc-ready

A Claude plugin that makes post-quantum readiness a default. With it loaded,
Claude applies post-quantum cryptography (PQC) practice whenever work touches
TLS, SSH, VPNs, certificates, tokens, key exchange, signatures, key management
or blockchain keys, whether or not you mention quantum computers.

It is modelled on the public guide
[Post-Quantum Cryptography, Explained](https://pqc101.com/) by Dr. Alvaro
Cintas, rewritten as working instructions for Claude and extended with
standards detail, per-stack configuration and a code scanner.

Deadlines and algorithm status were checked on 2026-12-31, library versions on
2026-12-05. See "Keeping it current" below.

## Install in Claude Desktop

The quickest way is to add this repository as a plugin marketplace:

1. Open the Claude desktop app.
2. Go to **Customize > Plugins**.
3. Select **Add > Add marketplace**.
4. Enter `tistaharahap/pqc-ready-skill` and confirm.
5. Find **pqc-ready** in the list and select **Add**.
6. Start a new conversation or Cowork task and ask something like
   "Make this nginx config PQC-ready".

Prefer a file? Download
[`pqc-ready.plugin`](https://github.com/tistaharahap/pqc-ready-skill/releases/latest/download/pqc-ready.plugin)
and use **Customize > Plugins > Add > Upload plugin**. The full guide, including
the skill-only zip, updates and plan requirements, is in
[Install](#install) below.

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
│   │   ├── standards-and-deadlines.md NIST schedule, CNSA 2.0, recent events, how to read "X is broken" news
│   │   ├── bitcoin-and-blockchain.md  exposure and proposals
│   │   └── glossary.md                plain-language terms
│   └── scripts/pqc_scan.py    crypto inventory scanner (Python 3.8+, no dependencies)
├── tests/                     scanner and packaging tests (standard library unittest)
├── tools/validate_plugin.py   checks manifests and SKILL.md before packaging
├── .github/workflows/         CI on every push and PR; release bundles on version tags
├── package.sh                 builds dist/pqc-ready.plugin and dist/pqc-ready-skill.zip
├── LICENSE                    MIT
└── README.md
```

## What Claude does differently

- Uses hybrid key exchange (X25519 + ML-KEM-768) instead of classical-only.
- Chooses ML-DSA or hash-based signatures deliberately, and says when a
  classical signature is being kept for compatibility.
- Flags DSA, DH groups 22 to 24 and pairings for immediate replacement, and
  steers new keys away from P-256 and Ed25519.
- Insists on TLS 1.3, AES-256 and no hand-rolled crypto.
- Designs for crypto-agility: algorithms from configuration, versioned
  ciphertexts and signatures, no fixed-size key or signature fields.
- Runs an inventory and writes a prioritized migration plan on request.
- Checks current library support and deadlines instead of quoting from memory.

## Install

### Claude desktop app (recommended)

Plugins you add in the desktop app are saved to your Claude account, so the
same install also shows up in chat on claude.ai and mobile, in Cowork, and in
Claude Code (as a synced plugin). Pick one of these three ways.

**1. Add this repository as a marketplace (gets updates).**

1. Open the Claude desktop app and go to **Customize > Plugins**.
2. Select **Add > Add marketplace** and enter `tistaharahap/pqc-ready-skill`.
3. Find **pqc-ready** in the list and select **Add**.
4. Optional: on the marketplace, turn on **Sync automatically** so new
   versions arrive without you doing anything. Otherwise use
   **Check for updates** now and then.

**2. Upload the plugin file (no GitHub needed).**

1. Download [`pqc-ready.plugin`](https://github.com/tistaharahap/pqc-ready-skill/releases/latest/download/pqc-ready.plugin)
   from the [latest release](https://github.com/tistaharahap/pqc-ready-skill/releases/latest).
2. In the desktop app, go to **Customize > Plugins > Add > Upload plugin** and
   choose the file.

An uploaded plugin does not update itself. Upload the newer file to update.

**3. Upload just the skill.**

1. Download [`pqc-ready-skill.zip`](https://github.com/tistaharahap/pqc-ready-skill/releases/latest/download/pqc-ready-skill.zip).
2. Go to **Customize > Skills**, select **+ > Create skill > Upload a skill**,
   and choose the zip.

Skills need code execution turned on: **Settings > Capabilities** on Free,
Pro and Max plans; on Team and Enterprise an Owner turns it on and may limit
which plugins and skills members can add.

After installing, start a new conversation or Cowork task. Ask something like
"Make this nginx config PQC-ready" and Claude loads the skill by itself, or
type `/` in the message box and pick **pqc-ready**. In chat the scanner runs in
Claude's sandbox on files you upload; in Cowork it runs on the folders you
give the task.

Each release's `SHA256SUMS` lists checksums for both files.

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

If you already added the plugin in the desktop app with the same account, you
do not need this: Claude Code picks it up as a synced plugin at the next
session start (or after `/reload-plugins`).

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

### Working on the plugin locally

From a clone, install straight from the working copy instead of GitHub:

```bash
claude plugin marketplace add ./pqc-ready-skill
claude plugin install pqc-ready@pqc-ready-skill
```

To try a local change in the desktop app, run `./package.sh` and upload
`dist/pqc-ready.plugin` as in option 2 above.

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
- uses: actions/checkout@v6
- uses: actions/checkout@v6
  with:
    repository: tistaharahap/pqc-ready-skill
    ref: v0.1.0          # pin a release; bump when you upgrade
    path: .pqc-ready
- name: PQC gate
  run: python3 .pqc-ready/skills/pqc-ready/scripts/pqc_scan.py . --exclude '.pqc-ready/*' --fail-on critical
```

## Development

Everything uses the Python standard library; there is nothing to install.

```bash
python3 -m unittest discover -s tests -t . -v   # scanner and packaging tests
python3 tools/validate_plugin.py                 # manifest and SKILL.md checks
./package.sh                                     # builds dist/ (needs zip)
```

CI runs the tests on Python 3.8 to 3.14 (plus macOS and Windows) and builds
the bundles on every push and pull request; the built files are attached to
each run as an artifact.

To release, bump `version` in both `.claude-plugin/plugin.json` and
`.claude-plugin/marketplace.json` (for example to 0.1.1), merge, then push a
matching tag:

```bash
git tag v0.1.1 && git push origin v0.1.1
```

The release workflow checks the tag against the version, runs the tests, and
publishes `pqc-ready.plugin`, `pqc-ready-skill.zip` and `SHA256SUMS` on a
GitHub release. The download links above always point at the latest one.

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

## License

[MIT](LICENSE). Copyright (c) 2026 Tista.

## Credits

- Dr. Alvaro Cintas, [pqc101.com](https://pqc101.com/), for the guide this
  skill is modelled on. The text here is original wording; visit the site for
  the illustrated, interactive version.
- NIST, NSA, the OpenSSH and OpenSSL projects, and Open Quantum Safe for the
  primary material referenced throughout.
