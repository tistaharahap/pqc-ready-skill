# Stack recipes: concrete settings and how to verify them

Checked 2026-12-05; curve and deadline guidance updated 2026-12-31. **Version numbers here are a starting point.** Library
support is changing release by release. Before telling a user "your version
supports this", run the verification command or check the project's release
notes. Where an entry says "reported", it came from secondary sources and was
not confirmed against the project's own documentation.

## Contents

1. Verify first: commands that tell the truth
2. TLS libraries and servers
3. Languages and runtimes
4. SSH
5. VPNs and tunnels
6. Tokens: JWT, JWS, JWE
7. Data at rest, envelope encryption, HPKE
8. PKI and certificates
9. Code and firmware signing
10. Databases, schemas and wire formats
11. Cloud and edge
12. Support snapshot table

## 1. Verify first

```bash
# What does this OpenSSL build have?
openssl version
openssl list -kem-algorithms | grep -i -E 'mlkem|ml-kem'
openssl list -signature-algorithms | grep -i -E 'ml-dsa|slh-dsa'
openssl list -tls-groups 2>/dev/null        # newer builds

# What does a live endpoint negotiate? (needs OpenSSL 3.5+ on the client)
openssl s_client -connect example.com:443 -groups X25519MLKEM768 </dev/null 2>/dev/null \
  | grep -i -E 'Negotiated TLS1.3 group|Server Temp Key|Protocol'

# Does it still work for clients that offer only classical groups?
openssl s_client -connect example.com:443 -groups X25519 </dev/null 2>/dev/null | grep -i Protocol

# What signs the certificate chain?
openssl s_client -connect example.com:443 -showcerts </dev/null 2>/dev/null \
  | openssl x509 -noout -text | grep -E 'Signature Algorithm|Public Key Algorithm'

# SSH: what this client supports, and what a session actually used
ssh -V
ssh -Q kex | grep -E 'mlkem|sntrup'
ssh -v user@host exit 2>&1 | grep -E 'kex: algorithm'
sshd -T 2>/dev/null | grep -i kexalgorithms      # effective server config

# Runtimes
go version; java -version; node -p "process.versions.openssl"; \
python3 -c "import ssl, cryptography; print(ssl.OPENSSL_VERSION, cryptography.__version__)"
```

A browser's security panel (or the Cloudflare/Chrome "key exchange" field) also
shows whether a page negotiated `X25519MLKEM768`.

Supported is not the same as offered, and offered is not the same as
negotiated. Check the negotiated result.

## 2. TLS libraries and servers

Post-quantum key exchange requires **TLS 1.3**. The usual fix has three parts:
a TLS library that has ML-KEM, TLS 1.3 enabled, and a group list that puts the
hybrid first while keeping classical fallbacks for old clients.

**OpenSSL 3.5 and later** has ML-KEM, ML-DSA and SLH-DSA natively, and its
default TLS group list already prefers `X25519MLKEM768`. Most of the time the
right move is to upgrade and **remove** any explicit curve/group pinning that
predates it. Older OpenSSL (3.0 to 3.4) needs the Open Quantum Safe provider,
which is for experiments, not production.

Explicit group lists that pin only classical curves are the most common reason
a modern stack silently negotiates classical key exchange.

The examples below keep `X25519` and P-256 only as fallbacks for old clients.
Sessions that land on them have no post-quantum protection, and US agencies
asked in December 2026 for such curves to be replaced quickly. Log the
negotiated group, and drop these fallbacks once clients allow it. Where NIST
rules bind, standalone P-256 must be gone after 2027.

```nginx
# nginx (built against OpenSSL 3.5+)
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;
```

```apache
# Apache httpd (mod_ssl, OpenSSL 3.5+)
SSLProtocol -all +TLSv1.2 +TLSv1.3
SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1:secp384r1
```

```haproxy
# HAProxy (OpenSSL 3.5+ or AWS-LC)
global
    ssl-default-bind-curves X25519MLKEM768:X25519:P-256:P-384
    ssl-default-bind-options ssl-min-ver TLSv1.2
```

```ini
# openssl.cnf system-wide default
openssl_conf = openssl_init
[openssl_init]
ssl_conf = ssl_sect
[ssl_sect]
system_default = system_default_sect
[system_default_sect]
Groups = X25519MLKEM768:X25519:prime256v1:secp384r1
MinProtocol = TLSv1.2
```

- **Envoy, Caddy, Traefik, Kubernetes ingress**: these follow their TLS
  library (BoringSSL, Go's `crypto/tls`). Go-based proxies built with Go 1.24+
  offer the hybrid by default. Check that no config pins curves.
- **Higher-assurance or CNSA-style**: use `SecP384r1MLKEM1024`.
- **FIPS-constrained**: prefer `SecP384r1MLKEM1024` if X25519 is not allowed in
  the environment. `SecP256r1MLKEM768` relies on a curve NIST disallows for
  standalone use after 2027; confirm its validation status before choosing it.
- **Operational risk**: the hybrid ClientHello is larger than one typical
  packet. A small number of old middleboxes, DPI devices and load balancers
  mishandle that. Roll out behind a flag, watch handshake failure rates, keep
  classical groups in the list.

## 3. Languages and runtimes

### Go

- `crypto/tls`: `X25519MLKEM768` is on by default since Go 1.24, **unless**
  `Config.CurvePreferences` is set. If code sets it, include
  `tls.X25519MLKEM768` first.
- `crypto/mlkem` (Go 1.24+): ML-KEM-768 and ML-KEM-1024.
- `crypto/mldsa` (Go 1.27+, reported August 2026): ML-DSA-44/65/87, plus ML-DSA
  in `crypto/x509` and TLS 1.3.

```go
cfg := &tls.Config{
    MinVersion: tls.VersionTLS13,
    // Leave CurvePreferences unset to get the library default (hybrid first).
}
```

### Java

- JDK 24+: ML-KEM (`KEM.getInstance("ML-KEM")`) and ML-DSA
  (`Signature.getInstance("ML-DSA")`) in the standard providers.
- JDK 27 (September 2026): hybrid key exchange for TLS 1.3 via JEP 527, with
  `X25519MLKEM768` enabled by default. Backports to LTS update releases are
  reported; check the release notes for the exact update level in use.
- Older JDKs: Bouncy Castle (`bcprov`, `bctls`) provides ML-KEM, ML-DSA,
  SLH-DSA and hybrid TLS groups.
- Check `jdk.tls.namedGroups` and any `-Djdk.tls.namedGroups=...` flag that
  pins classical groups.

### Node.js

- TLS follows the bundled OpenSSL. Builds on OpenSSL 3.5+ (Node 24 line and
  later) can negotiate `X25519MLKEM768`. Check
  `process.versions.openssl` and any `ecdhCurve` option, which pins groups.
- ML-KEM and ML-DSA are available in `node:crypto` / WebCrypto in recent
  releases (reported from 24.7). Verify by calling
  `crypto.generateKeyPairSync('ml-dsa-65')` on the target version before
  relying on it.

```js
// Do not pin classical curves. If you must set ecdhCurve, lead with the hybrid.
tls.createServer({ minVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768:X25519:P-256' });
```

### Python

- `ssl` follows the OpenSSL that Python is linked against. Print
  `ssl.OPENSSL_VERSION`. 3.5+ gives hybrid TLS by default.
- `cryptography` 48+ ships ML-KEM and ML-DSA primitives; 49+ adds ML-DSA in
  X.509. Availability depends on the backend it was built against.

```python
ctx = ssl.create_default_context()
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
# Avoid ctx.set_ecdh_curve("prime256v1"): it pins a single classical group.
```

### Rust

- `rustls` with the `aws-lc-rs` provider supports `X25519MLKEM768`; recent
  0.23.x releases prefer it by default. Confirm the provider and feature flags
  in `Cargo.toml` (`ring` alone does not provide ML-KEM).
- Primitives: RustCrypto `ml-kem`, `ml-dsa`, `slh-dsa`; `aws-lc-rs`; `oqs`
  bindings for experiments. Check each crate's audit status before production.

### .NET

- .NET 10 adds `MLKem`, `MLDsa` and `SlhDsa` in
  `System.Security.Cryptography`, backed by the platform library (OpenSSL 3.5+
  on Linux, CNG on recent Windows). Check `MLKem.IsSupported` at runtime.

### C / C++

- OpenSSL 3.5+ `EVP_PKEY` API with `"ML-KEM-768"`, `"ML-DSA-65"`,
  `"SLH-DSA-SHA2-128s"`; or AWS-LC / BoringSSL. `liboqs` for research.

### Browsers and mobile

- Current Chrome, Edge, Firefox and Safari offer `X25519MLKEM768` by default.
  For apps, the platform TLS stack decides: check minimum OS versions rather
  than app code.

## 4. SSH

- OpenSSH 9.0+ negotiates a post-quantum hybrid by default
  (`sntrup761x25519-sha512`). 9.9 added `mlkem768x25519-sha256`; 10.0 made it
  the default. 10.1+ warns when a session falls back to classical key exchange.
- The usual problem is not the version but an old hardening guide that pinned
  `KexAlgorithms` to classical names. Fix by removing the pin or by leading
  with the hybrids:

```sshconfig
# sshd_config and ssh_config
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256
```

- Other SSH implementations (Go `x/crypto/ssh`, libssh, Paramiko, Dropbear,
  JSch/MINA, appliance firmware, Git hosting) vary. Test each with `ssh -v`.
- Host keys and user keys are signatures and are still classical. Key
  exchange comes first, but Ed25519 and P-256 keys are on NIST's 2027 disallow
  list, so inventory them now. Remove any `ssh-dss` keys immediately. Post-quantum SSH key types are
  emerging; check `ssh -Q key` on current releases.

## 5. VPNs and tunnels

- **WireGuard**: the handshake is Curve25519 only. Mitigation available today:
  configure a `PresharedKey` per peer, which mixes a symmetric secret into the
  handshake and protects recorded traffic as long as the PSK was distributed
  safely. Rosenpass automates a post-quantum PSK exchange. Vendor products
  built on WireGuard may add their own post-quantum layer; ask them.
- **IPsec/IKEv2**: RFC 9370 (multiple key exchanges) allows adding ML-KEM
  alongside ECDH; RFC 8784 (post-quantum preshared keys) is the older
  mitigation. strongSwan 6.x supports ML-KEM. Appliance support varies.
- **IKE groups 22, 23 and 24** (strongSwan `modp1024s160`, `modp2048s224`,
  `modp2048s256`): remove immediately. US agencies named them among the most
  vulnerable, and NIST disallows this parameter type.
- **OpenVPN**: data channel is symmetric; the control channel is TLS, so it
  follows the linked OpenSSL and its `tls-groups` setting.
- **Tailscale, Cloudflare WARP, ZeroTier, commercial SASE**: vendor-specific.
  Put them on the vendor question list.

## 6. Tokens: JWT, JWS, JWE

- **Signed tokens (RS256, PS256, ES256, EdDSA)** are quantum-vulnerable
  signatures. Forgery is not retroactive, so short-lived tokens come after key
  exchange, but `ES256` and Ed25519 are disallowed by NIST after 2027. For a
  new classical-only consumer prefer `ES384`. Make tokens agile now:
  - Validate `alg` against an allow-list from configuration; never trust the
    header alone; never accept `none`.
  - Use `kid` and a JWKS endpoint so keys and algorithms can rotate without a
    deploy on the consumer side.
  - Keep lifetimes short. Long-lived signed artefacts (licences, offline
    entitlements, signed receipts kept for years) deserve earlier attention.
- **Size**: an ML-DSA-65 signature is about 4.4 KB once base64url-encoded.
  That overflows the 4 KB cookie limit and strains default header limits
  (often 8 KB). Options: ML-DSA-44 (about 3.2 KB encoded), opaque reference
  tokens with server-side lookup, or moving tokens out of cookies.
- **Encrypted tokens (JWE with RSA-OAEP or ECDH-ES)** are key establishment and
  are exposed to harvest-now-decrypt-later. Higher urgency. Prefer direct
  symmetric encryption (`dir` with A256GCM) where both ends can share a key, or
  an ML-KEM based algorithm once the libraries on both ends support one.
- JOSE and COSE identifiers for ML-DSA and ML-KEM are being registered through
  the IETF. Check the current state of the library in use before choosing
  identifiers; do not invent `alg` values.

## 7. Data at rest, envelope encryption, HPKE

- Symmetric envelope encryption (data key wrapped by a symmetric KMS key,
  AES-256-GCM) is already fine.
- The exposure is wherever a **public key** wraps or agrees on the data key:
  RSA-OAEP key wrapping, ECIES, PGP/GPG, `age` with X25519 recipients, sealed
  boxes, S/MIME, client-side encryption SDKs with asymmetric keyrings. Anything
  encrypted this way and stored where an adversary might copy it (backups,
  object storage, email) has the same harvest risk as network traffic.
- Fixes: wrap with a symmetric KMS key; or use a hybrid KEM (HPKE with an
  X25519 + ML-KEM-768 KEM such as X-Wing) through a library that implements it.
  Recent `age` releases have a hybrid post-quantum recipient type; verify the
  version.
- Store an algorithm/version tag with every ciphertext and wrapped key so a
  later re-wrap does not require re-encrypting the data.
- Re-wrapping keys does not protect copies an attacker already has. For the
  most sensitive long-lived data, plan re-encryption or accept and record the
  residual risk.

## 8. PKI and certificates

- Public web PKI still issues classical certificates; that is expected.
  Follow the CA/Browser Forum and your CA's roadmap.
- **Private/internal PKI** is where to move first: stand up an ML-DSA (or
  hybrid) test hierarchy, issue to non-production services, measure handshake
  size and client compatibility.
- OpenSSL 3.5+:

```bash
openssl genpkey -algorithm ML-DSA-65 -out ca.key
openssl req -x509 -new -key ca.key -subj "/CN=Test PQ Root" -days 365 -out ca.crt
openssl x509 -in ca.crt -noout -text | grep 'Signature Algorithm'
```

- Roots and intermediates live for 10 to 25 years. A root created today with
  RSA or ECDSA will outlive NIST's planned 2032 cut-off (2027 for P-256). Plan the replacement
  hierarchy now, and prefer a hash-based signature for the root.
- Check every place certificates are parsed: old parsers reject unknown OIDs
  and large fields.

## 9. Code and firmware signing

- Highest-priority signature use case, because verification happens for the
  whole life of the device and the verifier often cannot be updated.
- Use LMS or XMSS (SP 800-208) with HSM-enforced state, or SLH-DSA where state
  management is impractical. CNSA 2.0 names LMS/XMSS for this purpose.
- A device shipped today that verifies only RSA or ECDSA and has a 10+ year
  life needs either an updatable verifier or post-quantum verification from
  day one.
- Dual-sign during transition where the format allows it.

## 10. Databases, schemas and wire formats

- Columns: `BINARY(64)` for signatures, `VARCHAR(88)` for base64 keys and
  similar fixed widths will not hold post-quantum values. Use variable-length
  types with generous limits and store the algorithm identifier alongside.
- Protocol fields: one-byte or two-byte length prefixes sized for classical
  keys; fixed-offset parsers; UDP payloads assumed to fit in one datagram.
- Indexes and unique constraints on public keys: index a hash of the key.
- Message buses, logs and audit records that embed signatures grow accordingly.
- Database TLS (PostgreSQL `ssl_groups`/`ssl_ecdh_curve`, MySQL `tls_ciphersuites`
  and group settings, MongoDB, Redis) follows the linked OpenSSL. Check for
  pinned classical groups.

## 11. Cloud and edge

- Major CDNs and cloud load balancers offer hybrid post-quantum key exchange
  to browsers, often by default. Two things to check: the **TLS policy
  selected** on the listener (older named policies can exclude it), and the
  **origin connection** from edge to your servers, which is a separate TLS
  session and is frequently classical.
- KMS and HSM services have been adding ML-KEM and ML-DSA key types; support
  differs per provider, region and FIPS mode. Check current documentation.
- Service-to-service traffic inside a mesh (mTLS sidecars) is its own TLS
  stack with its own version.

## 12. Support snapshot (verify before quoting)

| Component | Hybrid key exchange | PQ signatures | Notes |
|---|---|---|---|
| OpenSSL | 3.5+ (default) | ML-DSA, SLH-DSA in 3.5+ | 3.0 to 3.4 need oqs-provider |
| BoringSSL / AWS-LC | Yes | ML-DSA | Underpins Chrome, Envoy, s2n, many AWS services |
| Go | 1.24+ (default) | `crypto/mldsa` 1.27+ (reported) | Pinning `CurvePreferences` disables it |
| Java | JDK 27 (default); LTS backports reported | ML-DSA API in JDK 24+ | Bouncy Castle for older JDKs |
| Node.js | With OpenSSL 3.5+ | Recent releases (reported) | `ecdhCurve` pins groups |
| Python | `ssl` with OpenSSL 3.5+ | `cryptography` 48+/49+ | Depends on backend |
| Rust (rustls) | With `aws-lc-rs` | Emerging | |
| .NET | Platform-dependent | .NET 10 `MLDsa`, `SlhDsa` | Check `IsSupported` |
| OpenSSH | 9.0+ (default), ML-KEM in 9.9+/10.0 default | Emerging | 10.1+ warns on classical |
| Browsers | Current versions, default | Not yet in public web PKI | |
| WireGuard | No (use PSK) | n/a | |
| IPsec (strongSwan 6) | Yes via RFC 9370 | Varies | |
