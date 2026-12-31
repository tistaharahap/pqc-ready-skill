# Migration playbook: inventory, prioritize, migrate, stay agile

Use this to run an audit, write a migration plan, or design a new system so it
never needs a painful migration.

## Contents

1. The seven steps
2. Inventory (CBOM) format
3. Prioritization worksheet
4. Phased plan template
5. Crypto-agility design
6. Vendor questions
7. Test checklist
8. Anti-patterns
9. Report template

## 1. The seven steps

1. **Inventory every use of public-key cryptography.** TLS endpoints (inbound
   and outbound), service mesh, VPNs, SSH, certificates and CAs, code and
   firmware signing, tokens, data-at-rest key wrapping, backups, email,
   databases, HSM/KMS keys, vendor and SaaS products, IoT and embedded devices,
   CI/CD signing, package signing. The output is a cryptographic bill of
   materials (CBOM).
2. **Rank by shelf life** with Mosca's inequality (x + y > z). Data that must
   stay secret for ten years or more, long-lived keys and roots of trust go
   first.
3. **Turn on hybrid key exchange now.** It is the cheapest change with the
   largest effect on harvest-now-decrypt-later. Often it is a library upgrade
   plus removing an old curve pin.
4. **Plan signatures deliberately.** Bigger certificates, hardware limits and
   long-lived roots make this slower. Start testing ML-DSA; choose hash-based
   signatures for firmware and roots.
5. **Build crypto-agility** so the next algorithm change is configuration.
6. **Question vendors** and get dated commitments in writing.
7. **Test the unglamorous parts**: packet sizes, middleboxes, column widths,
   memory on embedded targets, performance under real traffic.

## 2. Inventory (CBOM) format

One row per distinct use. Group identical uses (for example "all public HTTPS
listeners behind the same load balancer").

| Field | What to record |
|---|---|
| Asset / system | Service, device, pipeline or vendor product |
| Purpose | Key establishment, signature, key wrapping, authentication |
| Protocol / format | TLS 1.3, SSH, IKEv2, JWT, X.509, PGP, proprietary |
| Algorithm and parameters | For example ECDHE P-256, RSA-2048, ML-KEM-768 hybrid |
| Where chosen | Our code, our config, library default, vendor-controlled |
| Data protected | What, and its sensitivity |
| Secrecy or trust lifetime | Years the data must stay secret or the signature must be trusted |
| Exposure | Internet-facing, internal, air-gapped; can traffic be recorded? |
| Quantum status | Vulnerable / hybrid / post-quantum / symmetric-only |
| Fix | Target algorithm and the change required |
| Effort and owner | Config, upgrade, code change, hardware refresh, vendor-dependent |
| Evidence | How it was verified (scan, command output, vendor statement) |

The bundled scanner emits a JSON file in a compatible shape for the source-code
part of this table. If the organization uses CycloneDX, map the rows onto its
cryptographic-asset component types rather than inventing a format.

## 3. Prioritization worksheet

Score each row:

| Question | Higher priority when |
|---|---|
| Is it key establishment or encryption to a public key? | Yes (retroactive risk) |
| How long must the data stay secret? | 10+ years: treat as already exposed |
| Can an adversary record it? | Crosses the internet, a shared network, or sits in copyable storage |
| How long does the key or signature live? | Roots, firmware keys, device identities |
| Can the verifier or endpoint be updated later? | No (ROM boot code, deployed devices) |
| How long will migration take? | Hardware refresh or vendor dependency |
| Is there a mandate? | Regulator, customer contract, government supply chain |

Typical resulting order:

0. DSA, DH groups 22 to 24 and pairing-based cryptography, wherever they are
   found. US agencies asked for immediate mitigation on 30 December 2026.
   If replacement takes time, isolate the system or disable the feature.
1. Internet-facing and inter-site key exchange for sensitive data.
2. Firmware/boot/code-signing roots for devices with long service lives.
3. Asymmetric key wrapping for stored data and backups.
4. Internal service-to-service key exchange.
5. Internal PKI and certificate signatures.
6. Tokens and request signing. P-256 and Ed25519 keys before RSA and P-384.
7. Symmetric and hash upgrades (AES-128 to AES-256 where required).

## 4. Phased plan template

Adjust dates to the organization's own mandate. For orientation, NIST's
December 2026 schedule disallows curves under 384 bits (P-256, Ed25519) after
2027, deprecates RSA and P-384 after 2028, and plans to disallow
quantum-vulnerable public-key algorithms after 2032. Several large technology
companies have set 2029 as their own completion target. Plans written against
the older 2030/2035 dates need to be redone.

**Phase 0: now (weeks)**
- Remove DSA, DH groups 22 to 24 and pairing-based schemes, or isolate them.
- Stop issuing new P-256 and Ed25519 keys where the peer allows something else.
- Name an owner. Run the inventory. Scan repositories. Probe endpoints.
- Upgrade TLS libraries; enable TLS 1.3; remove classical-only group pins.
- Confirm hybrid key exchange on the edge, and on edge-to-origin links.
- Remove SSH `KexAlgorithms` pins; confirm hybrids are negotiated.
- Add a CI check that fails on new classical-only key exchange.
- Send the vendor questionnaire.

**Phase 1: next two quarters**
- Hybrid key exchange on all internal service-to-service traffic and VPNs
  (or PSK mitigation where the protocol has none).
- Replace asymmetric key wrapping for stored data; add algorithm tags.
- Introduce the crypto interface layer; remove hard-coded sizes.
- Stand up a post-quantum test PKI; measure handshake and token sizes.
- Decide the firmware/code-signing scheme for new products.

**Phase 2: following year**
- Post-quantum or hybrid signatures in internal PKI and signing pipelines,
  finishing P-256 and Ed25519 signing keys before the end of 2027 where NIST
  dates apply.
- New devices ship with post-quantum verification or an updatable verifier.
- Rotation drills: switch a parameter set, then switch an algorithm family,
  in a staging environment, and time it.
- Track public PKI and standards for tokens; adopt when the ecosystem can.

**Phase 3: ahead of the deadline that applies**
- Retire classical-only paths; keep classical only inside hybrids.
- Re-run the inventory; chase vendor stragglers; record exceptions with
  mitigations (isolation, monitoring for weak crypto in traffic).

## 5. Crypto-agility design

The goal: changing an algorithm is a configuration change and a key rotation,
not a rewrite and not a hardware refresh.

- **One seam per purpose.** A small internal interface such as `sign`,
  `verify`, `encapsulate`/`decapsulate`, `seal`/`open`. Application code calls
  the seam, never a specific algorithm.
- **Algorithms from configuration.** Suite identifiers such as
  `kem = "x25519-mlkem768"`, `sig = "ml-dsa-65"` selected by config or policy
  service. Provide an allow-list and a preferred order.
- **Self-describing artefacts.** Every ciphertext, wrapped key, signature and
  stored public key carries a version or suite identifier. Readers dispatch on
  it. This is what makes old data readable after a switch.
- **No assumed sizes.** Variable-length storage and wire fields. No stack
  buffers sized for 32 or 64 bytes. Length prefixes wide enough for tens of KB.
- **Negotiation with a floor.** Protocols negotiate the best common suite, and
  policy sets a minimum so a downgrade to classical-only is refused or alarmed.
- **Rotation as routine.** Automated key rotation, overlapping validity,
  dual-read/single-write during transitions, and a tested rollback.
- **Dependencies you can upgrade.** Crypto comes from a library that is
  updated regularly, not vendored copies or frozen forks.
- **Hardware headroom.** New devices: enough flash and RAM for larger keys
  and signatures, an updatable verifier, and a vendor commitment on algorithm
  updates.
- **Observability.** Log or export the negotiated key-exchange group and
  signature algorithm so progress and regressions are measurable.

Two tabletop tests show whether agility is real:

1. A parameter set is weakened (move from ML-KEM-768 to ML-KEM-1024). How
   long does it take?
2. A whole family falls (move from ML-KEM to HQC or another family). How long?

If either answer is "years", the system is not crypto-agile.

Minimal illustration of the seam (language-neutral):

```text
suite = config.kem_suite                 # e.g. "x25519-mlkem768-v1"
ct, secret = kem[suite].encapsulate(peer_public_key)
envelope = { suite: suite, kem_ct: ct, body: aead_seal(derive(secret), data) }

# reading
kem[envelope.suite].decapsulate(...)     # dispatch on what the data says it is
```

## 6. Vendor questions

Ask every vendor whose product terminates TLS, stores your data, signs things
for you, or ships as a device:

1. Which post-quantum algorithms and parameter sets does the product support
   today, in which version? (Expect named algorithms: ML-KEM-768, ML-DSA-65.)
2. Is hybrid ML-KEM key exchange available on every interface, including
   management, replication and backend connections? On by default?
3. When will post-quantum signatures (ML-DSA, or hash-based for firmware) be
   supported? In which release?
4. Can algorithms be changed by software or configuration, without replacing
   hardware? What is the upgrade path for deployed units?
5. Is the cryptographic module validated (FIPS 140-3 or the scheme that
   applies) with the post-quantum algorithms included?
6. How is firmware signed today, and when does that become quantum-resistant?
7. Can you provide a CBOM for the product?
8. What is the dated roadmap, and will you commit to it contractually?

Record the answers in the inventory with dates. "Quantum-safe" without a named
algorithm is not an answer.

## 7. Test checklist

- [ ] Handshakes succeed with hybrid first and still succeed for clients that
      offer only classical groups.
- [ ] Handshake failure rate and latency before/after, per client population.
- [ ] Path MTU, fragmentation, and UDP-based protocols (QUIC, DTLS, IKE).
- [ ] Middleboxes: firewalls, DPI, TLS-inspecting proxies, old load balancers.
- [ ] Certificate chain size against any handshake or record limits.
- [ ] Token size against cookie, header, URL and gateway limits.
- [ ] Database column widths, message size limits, log pipelines.
- [ ] Embedded targets: flash, RAM, stack depth, boot time, signing time.
- [ ] HSM/KMS: key types available, throughput, backup format.
- [ ] Monitoring shows negotiated algorithms.
- [ ] Rollback works.

## 8. Anti-patterns

- Writing your own ML-KEM, ML-DSA or hybrid combiner.
- Waiting for a "final final" standard before starting the inventory.
- Dropping classical crypto and going PQ-only without a mandate to do so.
- Calling something quantum-safe because it uses AES-256, while the key that
  protects the AES key is exchanged with RSA or ECDH.
- Enabling the hybrid at the CDN and leaving edge-to-origin classical.
- Leaving a five-year-old `ssl_ecdh_curve` or `KexAlgorithms` line in place.
- Fixed-size columns and buffers for keys and signatures.
- Treating QKD as the migration plan.
- Moving from P-256 to P-384 and calling it a migration.
- Creating a new 20-year root CA or device identity with RSA or ECDSA.
- Assuming a library that implements an algorithm is validated for compliance.

## 9. Report template

```markdown
# Post-quantum readiness review: <system>

Date: <date>. Scope: <what was examined, and how>. Not examined: <limits>.

## Summary
<Three to five sentences: overall posture, biggest exposure, cheapest fix.>

## Findings by priority
| # | Where | Use | Algorithm today | Why it matters | Fix | Effort |
|---|-------|-----|-----------------|----------------|-----|--------|

## Quick wins (this sprint)
## Planned work (this quarter / this year)
## Vendor and infrastructure follow-ups
## Agility gaps
## What was not verified
```
