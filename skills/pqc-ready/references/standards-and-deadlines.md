# Standards, deadlines and recent events

Snapshot taken **2026-12-05**. This is the most perishable file in the skill.
When an answer will drive a plan, a budget or a compliance statement, confirm
against the primary source and say when you checked.

Confidence labels used below:

- **[primary]** confirmed against the issuing body's own publication.
- **[reported]** taken from secondary coverage and not confirmed against the
  primary text. Verify before relying on it.

## Contents

1. Timeline
2. NIST standards status
3. NIST IR 8547: the transition schedule
4. US federal and national-security requirements
5. Other jurisdictions and industry targets
6. November to December 2026 events
7. Reading cryptanalysis news
8. Primary sources

## 1. Timeline

| When | What |
|---|---|
| 1977 | RSA published; security rests on factoring. |
| 1985 | Elliptic-curve cryptography proposed independently by Koblitz and Miller. |
| 1994 | Shor's algorithm: a quantum computer could factor and compute discrete logs efficiently. |
| 2005 | Regev introduces Learning With Errors, the basis of most lattice cryptography. |
| 2016 | NIST opens its post-quantum competition (69 complete first-round submissions). |
| 2022 | NIST selects Kyber, Dilithium, Falcon and SPHINCS+. SIKE, a late-round candidate, is broken on a laptop. |
| Apr 2022 | OpenSSH 9.0 makes a post-quantum hybrid its default key exchange. |
| Aug 2024 | FIPS 203 (ML-KEM), 204 (ML-DSA), 205 (SLH-DSA) published. Browsers and CDNs roll out hybrid key exchange. |
| Mar 2025 | NIST selects HQC as a code-based backup KEM. |
| Apr 2025 | OpenSSL 3.5 ships ML-KEM, ML-DSA, SLH-DSA with hybrid TLS preferred by default. |
| Jun 2026 | US Executive Order 14412 and OMB M-26-15 set dated federal requirements. [reported] |
| 27 Oct 2026 | NIST publishes the final IR 8547 transition report. |
| 30 Nov 2026 | Anthropic publishes a theoretical quantum algorithm against structured lattices. |
| 1-2 Dec 2026 | NSA advisory "Immediate Actions to Push Toward Post-Quantum"; joint statement from eight technology companies. |

## 2. NIST standards status

| Standard | Status at snapshot |
|---|---|
| FIPS 203 ML-KEM | Final (Aug 2024) [primary] |
| FIPS 204 ML-DSA | Final (Aug 2024) [primary] |
| FIPS 205 SLH-DSA | Final (Aug 2024) [primary] |
| FIPS 206 FN-DSA | In development; draft submitted for approval Aug 2025; not final at snapshot [reported]. Check before recommending. |
| HQC | Selected Mar 2025; FIPS in development [reported] |
| SP 800-208 LMS/XMSS | Final (2020) [primary] |
| SP 800-227 (KEM guidance) | Covers how to use and combine KEMs [reported] |

NIST has said it has no current plans to select further KEMs beyond ML-KEM and
HQC. A separate process for additional signature schemes is ongoing.

## 3. NIST IR 8547: the transition schedule

Final version published 27 October 2026 (the November 2024 draft is
withdrawn). [primary for existence and date; details below are reported]

- Quantum-vulnerable public-key algorithms are **deprecated after 2030** and
  **disallowed after 2035**. This applies to RSA, Diffie-Hellman/MQV, ECDH,
  ECDSA and EdDSA.
- **Load-bearing change from the draft:** the 2030 deprecation now covers
  *all* approved strengths. The 2024 draft only deprecated 112-bit parameters
  (RSA-2048, P-224) in 2030 and left P-256, P-384, RSA-3072 and Ed25519 alone
  until 2035. Plans written against the draft that say "we use P-384 so we
  are fine until 2035" are out of date.
- "Deprecated" means still usable, with the data owner accepting the risk.
  "Disallowed" means not permitted for that purpose. Processing old data
  (decrypting, verifying old signatures) is treated as legacy use.
- **ML-KEM-768 is the recommended default** parameter set. Other sets are for
  where 768 is impractical or a higher level is required.
- **Hybrids are accommodated.** A hybrid key establishment can be acceptable
  (including for FIPS 140 validation) when at least one component is an
  approved scheme and the secrets are combined with an approved method. Dual
  signatures are acceptable if at least one component is approved. NIST
  describes hybrids as transitional and sets no end date for them.
- LMS and XMSS are named for software and firmware signing. Devices whose
  verification code cannot be updated and that may still be in service when a
  capable quantum computer exists should verify quantum-resistant signatures.
- Symmetric algorithms and hashes at current approved strengths are not being
  retired on this schedule.

## 4. US federal and national-security requirements

**Executive Order 14412 (22 Jun 2026) and OMB M-26-15 (24 Jun 2026)** [reported]

- High-value assets and high-impact systems: post-quantum **key establishment
  by 31 Dec 2030**, post-quantum **signatures by 31 Dec 2031**.
- TLS 1.3 support by 2 Jan 2030.
- Lower-risk systems keep the 2035 goal.
- A contractor (FAR) rule and revised cryptographic-module validation
  processes were directed; watch for them if the user sells to the US
  government.

**CNSA 2.0 (NSA, national security systems)** [reported from NSA FAQ]

- Algorithms: ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512; LMS or XMSS for
  firmware and software signing. SLH-DSA is not in the suite.
- New acquisitions to be CNSA 2.0 compliant from 2027; equipment that cannot
  support it phased out by the end of 2030; in use by the end of 2031.
- These bind national security systems and their suppliers. Commercial
  organizations often adopt them as a conservative profile.

**NSA advisory, December 2026: six actions** [reported]

1. Inventory cryptography (TLS, IPsec, SSH, certificates, code signing, Wi-Fi,
   identity credentials), with owners and patch levels; flag long-lived data
   and mission-critical or internet-facing systems.
2. Move TLS services to TLS 1.3 and enable post-quantum settings where
   available.
3. Stand up post-quantum certificate authorities and roots of trust.
4. Replace certificates and re-sign software, firmware and updates.
5. Update products to enable post-quantum algorithms; press vendors where no
   update exists; test before production.
6. Triage what cannot be upgraded: mitigation plan, isolation, detection of
   weak crypto in traffic.

The advisory is addressed to national security systems but is a sound
ordering for anyone. It did not change CNSA 2.0 dates or algorithms.

## 5. Other jurisdictions and industry targets

All [reported]; confirm with the relevant authority.

- **UK NCSC**: discovery and plan by 2028, highest-priority migrations by
  2031, complete by 2035.
- **EU**: a coordinated roadmap asks member states to begin by the end of
  2026 and protect high-risk use cases by the end of 2030.
- **Germany (BSI), France (ANSSI)**: favour hybrids and have historically
  recommended conservative KEMs (FrodoKEM, and Classic McEliece). Positions on
  Classic McEliece were reported to be changing in 2026. Read the current
  BSI TR-02102 before quoting either way.
- **Industry**: Google, Microsoft and Cloudflare have each stated 2029 as a
  target for their own migrations.
- **Sector regulators** (finance, health, payments, telecom) increasingly
  reference these dates. Ask the user which apply. For a regulated financial
  firm, the local regulator's position matters more than NIST's.

If the user is outside the US, NIST's dates are a reference point, not an
obligation. Their own regulator, their customers' requirements and their
suppliers' roadmaps set the real deadline.

## 6. November to December 2026 events

**The structured-lattice result (30 Nov 2026)**

- Anthropic published a set of theoretical papers, including a quantum
  algorithm for certain structured (module/ring) lattice problems, the
  mathematics under ML-KEM and ML-DSA. It was reported as discovered by an
  internal Claude research model.
- It is a "galactic" algorithm: asymptotically faster than previous methods,
  but only at input sizes far beyond anything computable. For the standardized
  parameter sets, independent reviewers estimated costs astronomically higher
  than the best existing attacks, which are themselves out of reach.
- It is a quantum algorithm. No classical improvement against mainstream
  lattice schemes was reported.
- It does not affect RSA or elliptic curves, which remain broken by Shor.
- It does not apply to hash-based signatures (SLH-DSA, LMS, XMSS) or to
  code-based KEMs (HQC). FN-DSA also uses structured (NTRU) lattices and
  should be treated as in the same family until assessed.
- What it changes: long-term confidence in structured lattices is lower than
  it was. Attacks tend to improve, so a theoretical result is a reason to
  prepare options, not a reason to stop.

**What independent reviewers recommended** (the Cryptography Incident Review
Group, as reported):

1. Continue the transition to post-quantum cryptography.
2. Choose the highest security level each application can support.
3. Use hybrids that combine schemes built on different mathematics.
4. Design systems so an individual scheme can be replaced quickly.
5. Standardize more schemes of diverse design.

**Joint statement (2 Dec 2026)** [primary: published by the signatories]

Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI and Oracle
jointly backed US government guidance to move to the NIST post-quantum
standards and to accelerate migration. The statement sets no date.

**Net effect on recommendations**

- Keep migrating off RSA and elliptic curves. That urgency is unchanged.
- ML-KEM remains the default, deployed as a hybrid.
- Treat ML-KEM-768 as the floor; use 1024 where affordable for long-lived
  secrets.
- Put hash-based signatures on the longest-lived trust anchors.
- Plan a route to a second family (HQC) and invest in crypto-agility.

## 7. Reading cryptanalysis news

When a headline says a post-quantum scheme is "broken", work through these
before changing any advice:

1. **Search for the primary source and expert commentary.** Do not rely on
   this file or on memory.
2. **Classical or quantum?** A classical attack matters today. A quantum
   attack matters when a suitable machine exists.
3. **Asymptotic or concrete?** What is the cost against the *standardized
   parameter sets*, in operations and memory? Compare with 2^128 and with
   known best attacks.
4. **Which family and which assumptions?** Structured lattices, unstructured
   lattices, codes, hashes, isogenies. A result in one family does not
   transfer to another.
5. **Scheme or implementation?** Side-channel and fault attacks on a specific
   library are fixed by patching, not by changing algorithm.
6. **What do NIST, national agencies and independent cryptographers say?**
   Has any deadline or recommendation actually moved?
7. **Is it peer-reviewed or verified?** Claims have been retracted before.

Then answer in this shape: what was found, whether it is practical, what it
affects, what it does not affect, and whether the recommended actions change.
Usually the actions are the same: hybrids, agility, diversification. Remember
the precedent on both sides: SIKE went from finalist to broken in a weekend,
and many alarming preprints have turned out to be wrong.

## 8. Primary sources

- NIST PQC project: https://csrc.nist.gov/projects/post-quantum-cryptography
- FIPS 203: https://csrc.nist.gov/pubs/fips/203/final
- FIPS 204: https://csrc.nist.gov/pubs/fips/204/final
- FIPS 205: https://csrc.nist.gov/pubs/fips/205/final
- NIST IR 8547 (final): https://csrc.nist.gov/pubs/ir/8547/final
- CISA quantum readiness: https://www.cisa.gov/quantum
- NSA advisory PP-26-4956: https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF
- Joint statement: https://openai.com/index/joint-statement-post-quantum-cryptography/
- OpenSSH post-quantum page: https://www.openssh.org/pq.html
- Open Quantum Safe: https://openquantumsafe.org/
- Cloudflare post-quantum posts: https://blog.cloudflare.com/tag/post-quantum/
- Mosca, "Cybersecurity in an era with quantum computers": https://eprint.iacr.org/2015/1075
- Introductory guide this skill is modelled on: https://pqc101.com/
