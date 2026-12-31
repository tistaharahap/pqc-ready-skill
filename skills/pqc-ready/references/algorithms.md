# Algorithms: what breaks, what replaces it, how big it is

Checked 2026-12-05; classical status rechecked 2026-12-31. Sizes are from the FIPS documents and are stable. Status
lines (draft, final) are not; confirm at https://csrc.nist.gov/projects/post-quantum-cryptography.

## Contents

1. What a quantum computer does to today's crypto
2. The post-quantum standards
3. Size tables
4. Choosing: decision guide
5. Hybrids
6. Families and diversification
7. Things that are not PQC

## 1. What a quantum computer does to today's crypto

| Algorithm | Typical use | Quantum attack | Verdict |
|---|---|---|---|
| RSA (any size) | Key transport, signatures, certificates | Shor | Broken. Bigger keys do not help. |
| Finite-field Diffie-Hellman, DSA | Key exchange, signatures | Shor | Broken. |
| ECDH, X25519, X448 | Key exchange | Shor | Broken. |
| ECDSA, Ed25519, Ed448, Schnorr, secp256k1 | Signatures, wallets | Shor | Broken. |
| Pairing curves (BLS12-381, BN254) | BLS signatures, zk-SNARKs | Shor | Broken. |
| AES-128 | Encryption | Grover | Margin reduced. Still acceptable under NIST guidance; not permitted by CNSA 2.0. |
| AES-256, ChaCha20 | Encryption | Grover | Fine. |
| SHA-256, SHA-384, SHA-512, SHA-3 | Hashing, HMAC, KDF | Grover | Fine. |
| MD5, SHA-1, 3DES, RC4 | Legacy | n/a | Already broken or deprecated classically. Fix anyway. |

**The classical picture changed on 30 December 2026.** US agencies said new
mathematical discoveries put some of these at risk without a quantum computer.
No attack details or costs were published.

| Priority | Algorithms | NIST status |
|---|---|---|
| Replace immediately | DSA; DH groups 22, 23, 24; pairing curves (BN254, BLS12-381) | DSA signing and FIPS 186-type DH disallowed. Pairings were not found in the NIST schedule. |
| Replace quickly | P-256, Ed25519; by the wording also X25519 and secp256k1 | P-256 and Ed25519 deprecated now, disallowed after 2027 |
| Replace on schedule | RSA-2048 and up, P-384, P-521, Ed448, safe-prime DH | Deprecated after 2028, disallowed after 2032 (planned) |

See `standards-and-deadlines.md` for sources and caveats.

Two consequences drive every recommendation:

- **Confidentiality is retroactive.** Recorded ciphertext protected by RSA or
  ECDH key exchange becomes readable later. Fix key establishment first.
- **Authentication is not retroactive.** A signature only needs to resist
  forgery while it is relied on. The exception is anything verified for many
  years: firmware, boot chains, root certificates, signed archives, on-chain
  assets.

"Grover halves the key length" is the common shorthand. In practice Grover
parallelizes poorly, which is why NIST still treats AES-128 as acceptable.
Recommend AES-256 as the conservative, profile-proof choice without calling
AES-128 broken.

## 2. The post-quantum standards

| Standard | Name | Formerly | Does | Built on | Status |
|---|---|---|---|---|---|
| FIPS 203 | ML-KEM | CRYSTALS-Kyber | Key encapsulation | Module lattices (Module-LWE) | Final, Aug 2024 |
| FIPS 204 | ML-DSA | CRYSTALS-Dilithium | Signatures, general purpose | Module lattices | Final, Aug 2024 |
| FIPS 205 | SLH-DSA | SPHINCS+ | Signatures, conservative | Hash functions only | Final, Aug 2024 |
| FIPS 206 | FN-DSA | Falcon | Signatures, compact | NTRU lattices | **Not final** as of this check. Do not use in production; verify status. |
| (FIPS pending) | HQC | HQC | Key encapsulation, backup | Error-correcting codes | Selected Mar 2025; standard in development. |
| SP 800-208 | LMS, XMSS | | Stateful hash-based signatures | Hash functions | Final (2020). For firmware and software signing. |

Other names that come up:

- **FrodoKEM**: KEM on unstructured lattices (plain LWE). Larger and slower,
  more conservative. Not a NIST standard; ISO standardization and some
  European agencies favour it.
- **Classic McEliece**: code-based KEM with very large public keys (hundreds
  of KB to over 1 MB). Agency positions on it have been shifting; check the
  current BSI/ANSSI guidance before recommending it.
- **NTRU Prime (sntrup761)**: the KEM in OpenSSH's first post-quantum hybrid.
- **X-Wing**: a specific, tightly specified X25519 + ML-KEM-768 hybrid KEM
  intended for HPKE and general use.

## 3. Size tables (bytes)

### Key encapsulation

| Parameter set | NIST category | Public key | Ciphertext | Shared secret |
|---|---|---|---|---|
| X25519 (classical) | n/a | 32 | 32 | 32 |
| ML-KEM-512 | 1 | 800 | 768 | 32 |
| **ML-KEM-768** | 3 | 1,184 | 1,088 | 32 |
| ML-KEM-1024 | 5 | 1,568 | 1,568 | 32 |
| X25519MLKEM768 in TLS | hybrid | 1,216 (client share) | 1,120 (server share) | 64 |

HQC is roughly 2 to 7 KB for public keys and 4 to 14 KB for ciphertexts
depending on level; exact figures are not final.

### Signatures

| Parameter set | NIST category | Public key | Signature |
|---|---|---|---|
| Ed25519 (classical) | n/a | 32 | 64 |
| ECDSA P-256 (classical) | n/a | 64 | 64 (about 72 DER) |
| RSA-2048 (classical) | n/a | 256 | 256 |
| ML-DSA-44 | 2 | 1,312 | 2,420 |
| **ML-DSA-65** | 3 | 1,952 | 3,309 |
| ML-DSA-87 | 5 | 2,592 | 4,627 |
| SLH-DSA-128s | 1 | 32 | 7,856 |
| SLH-DSA-128f | 1 | 32 | 17,088 |
| SLH-DSA-192s | 3 | 48 | 16,224 |
| SLH-DSA-192f | 3 | 48 | 35,664 |
| SLH-DSA-256s | 5 | 64 | 29,792 |
| SLH-DSA-256f | 5 | 64 | 49,856 |
| FN-DSA-512 (draft) | 1 | 897 | about 666 |
| FN-DSA-1024 (draft) | 5 | 1,793 | about 1,280 |

SLH-DSA "s" variants are small and slow to sign; "f" variants sign faster and
are larger. Each exists in SHA2 and SHAKE flavours with identical sizes.
Verification is fast for all of them.

Rules of thumb: base64 adds a third. An ML-DSA-65 signature in a JWT is about
4.4 KB of text. A typical web TLS handshake carries about five signatures and
two public keys (leaf, intermediate, handshake signature, two certificate
transparency timestamps): with ML-DSA-44 that is roughly 15 KB extra, with
ML-DSA-65 roughly 20 KB.

## 4. Choosing: decision guide

**Key establishment**

- Default: hybrid X25519 + ML-KEM-768. This still holds after the December
  2026 statement: ML-KEM carries the security if X25519 is weakened, and NIST
  allows a retiring classical scheme inside an approved hybrid.
- Long-lived secrets, or a high-assurance posture: hybrid with ML-KEM-1024
  (for example `SecP384r1MLKEM1024` in TLS).
- Bound by CNSA 2.0: ML-KEM-1024.
- Bound by FIPS 140: a hybrid is acceptable when at least one component is an
  approved scheme and the secrets are combined with an approved method; if the
  environment forbids X25519, use `SecP384r1MLKEM1024`. Avoid starting new
  work on `SecP256r1MLKEM768`: P-256 is disallowed after 2027 and its place as
  the first input may complicate validation.
- Constrained device that cannot afford 768: say what is being traded away
  before choosing 512, and never for long-lived secrets.

**Signatures**

- General purpose (certificates, tokens, API signing, documents): ML-DSA-65.
  ML-DSA-44 where every byte matters.
- Roots of trust, firmware, boot, long-lived code signing: SLH-DSA, or LMS/XMSS
  where the signer can guarantee a one-time key is never reused (HSM-enforced
  state, no cloning, no restore-from-backup of signing state). Consider signing
  with both a hash-based scheme and ML-DSA.
- Bound by CNSA 2.0: ML-DSA-87 generally; LMS or XMSS for firmware and software
  signing. CNSA 2.0 does not include SLH-DSA.
- Size-critical (on-chain, tiny devices): FN-DSA is the compact option once
  FIPS 206 is final. It needs floating-point care and constant-time
  implementations; do not treat it as a drop-in.
- Classical signature unavoidable (peer or ecosystem limits): prefer ECDSA
  P-384 over P-256 or Ed25519, and record the replacement date.
- During transition, public ecosystems largely keep classical signatures in
  certificates because public CAs and clients must move together. Plan and
  test; switch internal PKI first.

**Symmetric**

- AES-256-GCM or ChaCha20-Poly1305. HKDF/HMAC with SHA-256 or SHA-384.
- Password hashing (Argon2id, scrypt, bcrypt) is unaffected in practice.

## 5. Hybrids

A hybrid runs a classical and a post-quantum algorithm together.

- **Hybrid KEM / key exchange:** both sides compute two shared secrets and feed
  both through a KDF into one session key. An attacker has to break both. This
  protects against a future quantum computer (the ML-KEM half) and against an
  unexpected flaw in the newer algorithm or its implementation (the classical
  half). The classical half gives no protection against a quantum attacker.
- **Hybrid (composite or dual) signatures:** a message carries two signatures
  and verifiers require both. Encodings are still settling in standards bodies.
  Use them where your ecosystem has agreed on a format; otherwise plan for
  parallel chains or a clean switch.

Names you will see:

| Context | Identifier |
|---|---|
| TLS 1.3 default hybrid | `X25519MLKEM768` (codepoint 0x11EC) |
| TLS 1.3 with NIST curves | `SecP256r1MLKEM768` (0x11EB), `SecP384r1MLKEM1024` (0x11ED) |
| SSH | `mlkem768x25519-sha256`, `sntrup761x25519-sha512` |
| Obsolete pre-standard draft | `X25519Kyber768Draft00`: replace with `X25519MLKEM768` |

Do not build your own combiner. Concatenating secrets or XORing them without
the specified KDF and transcript binding is a known way to get this wrong.

## 6. Families and diversification

| Family | Schemes | Notes |
|---|---|---|
| Structured (module/ring/NTRU) lattices | ML-KEM, ML-DSA, FN-DSA | Small and fast. The structure that makes them efficient is also what newer theoretical attacks target. |
| Unstructured lattices | FrodoKEM | Bigger, slower, fewer assumptions. |
| Codes | HQC, Classic McEliece | Different mathematics from lattices. |
| Hash-based | SLH-DSA, LMS, XMSS | Security rests only on hash functions. Signatures only. |

ML-KEM, ML-DSA and FN-DSA share a family. A serious advance against structured
lattices would affect all three at once. That is why the guidance is:
hybrids for key exchange, hash-based signatures for the longest-lived trust
anchors, a planned path to HQC, and crypto-agility everywhere.

## 7. Things that are not PQC

- **QKD (quantum key distribution)** uses quantum physics and special hardware
  to share keys over a link. It is not a replacement for PQC, does not
  authenticate by itself, and is not what the standards or mandates ask for.
- **"Quantum encryption", "quantum-proof", "military-grade quantum-safe"**
  without a named algorithm and parameter set: treat as marketing.
- **Bigger RSA or bigger curves**: no help against Shor. P-384 is treated
  better than P-256 in the December 2026 guidance, but only as a stopgap.
- **Quantum random number generators**: fine, but unrelated to this problem.
