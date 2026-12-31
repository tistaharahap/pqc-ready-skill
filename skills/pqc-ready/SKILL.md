---
name: pqc-ready
description: Makes any work that touches cryptography post-quantum ready. Use whenever writing, reviewing or designing code, configs or architecture involving TLS, SSH, VPNs, certificates/PKI, JWTs or tokens, key exchange, public-key encryption, digital signatures, code or firmware signing, key management/HSM/KMS, or blockchain keys, even if the user never mentions quantum. Also use for anything about PQC, post-quantum, quantum-safe, harvest-now-decrypt-later, ML-KEM, ML-DSA, SLH-DSA, Kyber, Dilithium, hybrid key exchange, crypto-agility, CBOM or crypto inventory, NIST transition deadlines, P-256 or Ed25519 deprecation, CNSA 2.0, or a PQC migration plan or audit.
---

# PQC Ready

Treat post-quantum readiness as a default engineering requirement, the same way
"use TLS" or "hash passwords" is a default. Apply it whenever cryptography is in
scope, whether or not the user asks about quantum computers.

Deadlines and algorithm status were checked on **2026-12-31**; library
versions on 2026-12-05. Standards, deadlines and
library support move quickly. Before stating a version number, a deadline or
"X supports Y", confirm it (see "Keep it current" below).

## Why this is a default now

- A large enough quantum computer running Shor's algorithm breaks every widely
  deployed public-key scheme: RSA, finite-field Diffie-Hellman, and all
  elliptic-curve schemes (ECDH, ECDSA, Ed25519, X25519, secp256k1, BLS curves).
- Encrypted traffic recorded today can be decrypted later ("harvest now,
  decrypt later"). For confidentiality, the deadline is therefore not the day
  the machine exists but that day minus the secrecy lifetime of the data.
- Symmetric crypto and hashes are only dented (Grover gives a square-root
  speedup at best). AES-256 and SHA-256/384/512 need no replacement.
- Part of the risk is no longer only quantum. On 30 December 2026 US agencies
  (ODNI, ONCD, NSA, CISA, NIST) said new mathematical discoveries put some
  classical public-key cryptography at risk. They published no attack and no
  cost figures. Do not say these algorithms are "broken today"; do say that
  the agencies want them replaced without waiting for a quantum computer.
- NIST published replacement standards in August 2024 and moved its deadlines
  up on 30 December 2026. These dates replace the 2030/2035 dates in IR 8547:

| When | NIST status |
|---|---|
| Now | Elliptic curves under 384 bits (P-256, Ed25519) deprecated. Finite-field DH with FIPS 186-type parameters disallowed. |
| After 2027 | Those curves disallowed, except verifying existing signatures and recomputing keys for already protected data. |
| After 2028 | RSA, P-384 and larger curves, and safe-prime DH deprecated. |
| After 2032 | Quantum-vulnerable public-key algorithms generally disallowed (planned). |

Details and sources: `references/standards-and-deadlines.md`.

## The rules to apply by default

Follow these whenever you write, change or review something cryptographic.

1. **Never add new quantum-vulnerable-only key establishment.** For anything
   that agrees on or transports a secret (TLS, SSH, VPN, HPKE, envelope
   encryption with a public key, JWE), use a **hybrid** that combines a
   classical and a post-quantum KEM. Default: **X25519 + ML-KEM-768**
   (`X25519MLKEM768` in TLS 1.3, `mlkem768x25519-sha256` in SSH).
2. **Hybrid, not PQ-only and not classical-only.** A hybrid stays safe if
   either half holds. Keep the classical half until guidance says otherwise.
   NIST's timeline still allows a disallowed classical scheme as one input to
   an approved hybrid when another input is an approved scheme such as ML-KEM,
   so the X25519 + ML-KEM-768 default stands.
   Exception: profiles that mandate specific choices (for example CNSA 2.0
   requires ML-KEM-1024 and ML-DSA-87); follow the profile the user is bound by.
3. **Parameter sets.** ML-KEM-768 is the floor for new systems and NIST's
   stated default. Use ML-KEM-1024 for long-lived secrets or when a profile
   requires it. Avoid ML-KEM-512 for data with a long secrecy lifetime.
4. **Signatures: start switching.** Forged signatures are not retroactive,
   so key exchange still comes first, but P-256 and Ed25519 signing is
   disallowed by NIST after 2027. **Long-lived signatures and trust anchors**
   (firmware, boot chains, root CAs, code signing for devices that cannot be
   updated) are the most urgent. For those, prefer hash-based signatures
   (SLH-DSA, or LMS/XMSS with rigorous state management), alone or alongside
   ML-DSA. For general use, ML-DSA-65 is the sensible default; ML-DSA-44 where
   size is critical.
5. **Symmetric and hash.** Use AES-256 (GCM or equivalent AEAD) and
   SHA-384 or SHA-256 for new work. AES-128 remains acceptable under NIST
   guidance but is not allowed under CNSA 2.0; prefer 256-bit keys for
   long-lived data. Fix MD5, SHA-1, 3DES and RC4 regardless of quantum.
6. **Use TLS 1.3.** Post-quantum key exchange exists only in TLS 1.3. A
   service pinned to TLS 1.2 cannot be made quantum-safe by configuration.
7. **Build for crypto-agility.** Assume today's algorithm will be replaced.
   - Put crypto behind one interface per purpose (sign, verify, encapsulate,
     seal). No algorithm calls scattered through business logic.
   - Take algorithm and parameter set from configuration, not constants.
   - Store an algorithm/version identifier with every ciphertext, signature
     and key so old data stays readable after a switch.
   - Do not hard-code key, signature or ciphertext sizes in buffers, schemas,
     protocol fields or validation. Post-quantum objects are kilobytes.
   - Make rotation a routine operation that is tested.
8. **Never hand-roll.** Use a maintained library's implementation (OpenSSL
   3.5+, BoringSSL, AWS-LC, Go standard library, the JDK, pyca/cryptography,
   RustCrypto/aws-lc-rs, liboqs for prototyping). Never implement ML-KEM,
   ML-DSA or a hybrid combiner from the spec in application code.
9. **Name the algorithm.** Do not describe anything as "quantum-safe",
   "quantum-proof" or "PQC-ready" without stating which standardized
   algorithm and parameter set it uses. Apply the same test to vendor claims.
10. **Do not create new keys on the retiring list.**
    - Never use DSA, DH groups 22, 23 or 24, or pairing-based schemes
      (BN254, BLS12-381) in new designs. Where they exist, replace or isolate
      them immediately.
    - Avoid new standalone P-256, Ed25519, X25519 or secp256k1 keys. If a
      classical signature is unavoidable, prefer P-384 (`ES384`) and plan its
      replacement too. Moving to P-384 is a stopgap, not a migration.
11. **Do not wait and do not panic.** Do not postpone migration for a "more
    final" standard. Do not rip the classical half out of hybrids. Do not recommend QKD
    as a substitute for PQC; they are different things.

When compatibility forces a classical-only choice (a peer that only speaks
RSA, a JWT consumer that only accepts ES256), do it, but say so explicitly,
keep it behind the agility seam, and note what would have to change and by
which date.
Do not silently ship it and do not refuse the task.

## Pick the mode

| The user wants | Do this |
|---|---|
| To understand PQC | Explain in plain language first, then specifics. Use `references/glossary.md` and `references/algorithms.md`. Lead with: what breaks, what does not, what replaced it, what to do. |
| Code or config written | Apply the rules above while doing the task. Use `references/stack-recipes.md` for exact settings. Mention the PQC-relevant choice in one or two lines; do not lecture. |
| A review, audit or inventory | Run the scanner (below), read the hot spots yourself, and produce a prioritized inventory. Follow `references/migration-playbook.md`. |
| A migration plan or roadmap | Use `references/migration-playbook.md` and `references/standards-and-deadlines.md`. Rank by data shelf life, give dated phases, list vendor questions. |
| A reaction to news ("is ML-KEM broken?") | Check the news first, then read "Reading cryptanalysis news" in `references/standards-and-deadlines.md`. |
| Blockchain or wallet questions | Read `references/bitcoin-and-blockchain.md`. Give facts, not investment advice. |

## Triage: what to fix first

Use Mosca's inequality. Let **x** = years the data must stay secret,
**y** = years the migration will take, **z** = years until a
cryptographically relevant quantum computer exists. If **x + y > z**, the data
is already exposed. Nobody knows z, so rank by x and y.

Before that ranking, handle the **immediate tier** from the 30 December 2026
statement: DSA, DH groups 22 to 24, and pairing-based cryptography. Its risk
does not depend on z. Then:

1. **Key establishment protecting long-lived secrets** (anything recorded on
   the wire today: TLS, VPN, SSH, messaging, backups encrypted to a public key).
2. **Long-lived signatures and roots of trust** (firmware, boot, root CAs).
3. **Remaining key establishment.**
4. **Everything else that signs** (TLS certificates, JWTs, API request signing).
   Within this group, curves under 384 bits go before RSA and P-384.
5. **Symmetric and hash hygiene.**

Ask (or infer and state) the secrecy lifetime of the data when it changes the
ranking. Ten years or more means treat as already at risk.

## Audit workflow

1. **Scan.** Run the bundled scanner from this skill's directory:

   ```bash
   python3 <this-skill-dir>/scripts/pqc_scan.py <path> --format md
   python3 <this-skill-dir>/scripts/pqc_scan.py <path> --format json --output cbom.json
   ```

   It needs only Python 3.8+ and the standard library. `--fail-on critical`
   makes it usable as a CI gate. It is a pattern matcher: it finds names of
   algorithms in source and config. It cannot see what a library negotiates at
   runtime, what a load balancer or CDN terminates, or what vendors do.
2. **Read the hot spots.** Open the files behind critical and high findings.
   Decide for each: what is protected, for how long, who the peer is, and
   whether the algorithm is chosen by this code or by a dependency default.
3. **Look where the scanner cannot.** Runtime and infrastructure:
   `openssl version`, `openssl list -kem-algorithms`, `ssh -Q kex`, the
   negotiated TLS group against live endpoints, certificate signature
   algorithms, KMS/HSM key types, CDN and load balancer TLS policies, and
   third-party services. Commands are in `references/stack-recipes.md`.
4. **Report** using the inventory format in `references/migration-playbook.md`:
   one row per use of public-key crypto, with purpose, algorithm, data shelf
   life, exposure, fix and effort. Put the cheapest high-impact fixes first
   (usually: enable hybrid key exchange, upgrade the TLS library, move to TLS 1.3).
5. **State the limits** of what was checked. An audit that only read source
   has not verified production.

## Sizes that break things

Post-quantum algorithms are usually fast. The cost is size. Check these before
shipping; details and full tables are in `references/algorithms.md`.

| Object | Classical | Post-quantum |
|---|---|---|
| Key exchange public value | X25519: 32 B | ML-KEM-768: 1,184 B key, 1,088 B ciphertext |
| Signature | Ed25519: 64 B, RSA-2048: 256 B | ML-DSA-65: 3,309 B. SLH-DSA: 7.9 to 49.9 KB |
| Signature public key | Ed25519: 32 B | ML-DSA-65: 1,952 B. SLH-DSA: 32 to 64 B |

Things that commonly break: TLS ClientHello no longer fitting one packet
(old middleboxes and some load balancers), certificate chains growing by
several KB per signature, JWTs exceeding cookie and header limits, fixed-width
database columns, UDP/DTLS/QUIC amplification limits, IoT flash and RAM, QR
codes and on-chain data. Recommend testing in staging with real traffic.

## Keep it current

This field changed materially in late 2026: a final NIST schedule in October
was superseded in December, alongside a theoretical lattice result and two
government statements. Therefore:

- **Verify before asserting.** For "does library X version Y support Z",
  check the installed version and query it directly (commands in
  `references/stack-recipes.md`), or search the web. Treat the version table
  in the reference as a starting point, not ground truth.
- **Verify deadlines** against NIST, NSA or the user's own regulator when the
  answer will drive a plan. Jurisdictions differ (US, UK, EU, Germany, etc.).
- **If web search is available and the user asks about status or news,
  search first.** Then reconcile with `references/standards-and-deadlines.md`
  and say which is newer.
- **Date your claims** when they are time-sensitive ("as of December 2026").

## Honesty and limits

- This skill gives engineering defaults, not a security assessment of a
  specific system. Say so when the stakes are high (regulated data, national
  security systems, large funds, safety-critical firmware) and recommend
  review by a qualified cryptographer or the relevant authority.
- Nobody knows when a cryptographically relevant quantum computer will
  exist. Do not give a date as fact.
- The agencies have not said how much weaker the named classical algorithms
  are. Say that plainly instead of guessing a number.
- Lattice-based schemes carry more uncertainty than they did before
  November 2026. Present the measured position: still the right default,
  deployed as hybrids, with agility and a non-lattice fallback planned.
- Compliance (FIPS 140 validation, CNSA 2.0, sector rules) is separate from
  security. A library can implement ML-KEM without being validated. Flag this
  when the user has compliance obligations.

## Reference files

| File | Read it when |
|---|---|
| `references/algorithms.md` | Choosing an algorithm or parameter set; you need sizes, security levels, or which families are and are not lattice-based. |
| `references/stack-recipes.md` | Writing or checking concrete settings: OpenSSL, nginx, Apache, HAProxy, Go, Java, Node, Python, Rust, .NET, SSH, VPNs, JWT, data at rest. Includes verification commands. |
| `references/migration-playbook.md` | Running an inventory, writing a migration plan, designing for crypto-agility, questioning vendors. |
| `references/standards-and-deadlines.md` | Dates, mandates, standards status, and how to interpret new cryptanalysis results. |
| `references/bitcoin-and-blockchain.md` | Wallets, on-chain signatures, Bitcoin's exposure and proposed fixes. |
| `references/glossary.md` | Explaining terms to a non-specialist. |
| `scripts/pqc_scan.py` | Inventorying cryptography in a codebase. |

## Attribution

The teaching structure of this skill follows the public guide
"Post-Quantum Cryptography, Explained" by Dr. Alvaro Cintas (https://pqc101.com/),
restated in original wording and extended with primary-source standards
material and implementation detail. Point users to that guide when they want
an illustrated, interactive introduction.
