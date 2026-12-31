#!/usr/bin/env python3
"""pqc_scan.py - inventory cryptography in a source tree and flag what is
quantum-vulnerable.

Standard library only. Python 3.8+.

    python3 pqc_scan.py <path> [--format md|json] [--output FILE]
                               [--fail-on critical|high|medium|low]
                               [--exclude GLOB ...] [--max-file-size BYTES]
                               [--max-findings N] [--no-openssl]

What it is: a pattern matcher that finds names of algorithms, protocol
versions and key-exchange settings in source code and configuration, and
classifies them by post-quantum risk.

What it is not: proof of what runs in production. It cannot see what a TLS
library negotiates by default, what a CDN or load balancer terminates, what
is inside compiled dependencies, or what vendors do. Treat the output as the
source-code part of a cryptographic inventory (CBOM), then verify at runtime.
"""

import argparse
import datetime
import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
from collections import Counter, defaultdict

VERSION = "0.2.0"

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

SEV_TITLES = {
    "critical": "Critical: classical-only key establishment, and algorithms to replace immediately",
    "high": "High: quantum-vulnerable signatures, identity keys and protocol limits",
    "medium": "Medium: legacy or pre-standard cryptography",
    "low": "Low: hardening and crypto-agility",
    "info": "Info: post-quantum cryptography already present",
}

# A line that mentions any of these is treated as post-quantum or hybrid, so
# classical names on the same line (the classical half of a hybrid, or the
# fallback entries of a group list) are not reported.
HYBRID = re.compile(
    r"(?i)ml[-_]?kem|mlkem|kyber|sntrup|x-?wing|frodokem|\bhqc\b"
)

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "dist", "build", "out",
    "target", ".venv", "venv", "env", "__pycache__", ".next", ".nuxt",
    ".terraform", ".idea", ".vscode", "coverage", ".tox", ".mypy_cache",
    ".pytest_cache", ".gradle", "Pods", ".cache", "bower_components",
    "site-packages", ".dart_tool", "DerivedData",
}

SKIP_FILES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "go.sum",
    "Cargo.lock", "poetry.lock", "Pipfile.lock", "composer.lock",
    "Gemfile.lock", "uv.lock", "bun.lockb", "pqc_scan.py",
}

SKIP_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg", ".bmp", ".tiff",
    ".pdf", ".zip", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".jar",
    ".war", ".class", ".so", ".dylib", ".dll", ".exe", ".o", ".a", ".bin",
    ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp3", ".mp4", ".mov",
    ".avi", ".wasm", ".pyc", ".map", ".lock", ".db", ".sqlite", ".parquet",
    ".der", ".p12", ".pfx", ".jks", ".keystore",
}

DOC_EXTS = {".md", ".mdx", ".rst", ".txt", ".adoc", ".html", ".htm"}
CONFIG_EXTS = {
    ".conf", ".cnf", ".cfg", ".ini", ".yaml", ".yml", ".toml", ".json",
    ".tf", ".tfvars", ".hcl", ".env", ".properties", ".xml", ".plist",
    ".service", ".nginx", ".tpl", ".j2",
}
CONFIG_NAMES = {
    "dockerfile", "sshd_config", "ssh_config", "nginx.conf", "haproxy.cfg",
    "openssl.cnf", "makefile", "caddyfile",
}
TEST_PARTS = {
    "test", "tests", "spec", "specs", "__tests__", "fixtures", "fixture",
    "testdata", "mocks", "mock", "e2e", "examples", "example", "samples",
}
DOC_PARTS = {"docs", "doc", "documentation"}
CERT_EXTS = {".pem", ".crt", ".cer"}


class Rule(object):
    def __init__(self, rid, severity, category, algorithm, pattern, why, fix,
                 suppress=None, window=0, exclusive=False):
        self.id = rid
        self.severity = severity
        self.category = category
        self.algorithm = algorithm
        self.pattern = re.compile(pattern)
        self.why = why
        self.fix = fix
        self.suppress = suppress
        self.window = window          # extra following lines checked for `suppress`
        self.exclusive = exclusive    # stop evaluating later rules on this line


FIX_KEX = ("Use a hybrid: X25519MLKEM768 in TLS 1.3, mlkem768x25519-sha256 in "
           "SSH, or a hybrid KEM (X25519 + ML-KEM-768) through a maintained library.")
FIX_SIG = ("Plan migration to ML-DSA-65 (general) or SLH-DSA / LMS / XMSS "
           "(firmware, roots). Urgent only if the signature or key is trusted "
           "for many years. Make the algorithm configurable now.")
FIX_SIG_SMALL = ("Move to ML-DSA-65 (general) or SLH-DSA / LMS / XMSS (firmware, "
                 "roots). If a peer only accepts classical signatures, P-384 is a "
                 "stopgap. Make the algorithm configurable now.")

RULES = [
    Rule(
        "TLS-LEGACY", "high", "protocol", "SSLv3 / TLS 1.0 / TLS 1.1",
        r"SSLv[23]\b|TLSv1(?:\.0)?(?![.\d_])|TLSv1[._]1\b|TLS1_[01]_VERSION"
        r"|VersionTLS1[01]\b|PROTOCOL_TLSv1(?:_1)?\b|PROTOCOL_SSLv"
        r"|TLSVersion\.TLSv1(?:_1)?\b|ssl-min-ver\s+TLSv1\.[01]\b",
        "Deprecated protocol versions with no route to post-quantum key exchange.",
        "Require TLS 1.3 (allow 1.2 only for clients that cannot upgrade).",
    ),
    Rule(
        "TLS-NO-13", "high", "protocol", "TLS capped at 1.2",
        r"(?i:max(?:imum)?[_-]?(?:tls[_-]?)?(?:version|protocol)\W+\S*?(?:1[._]2|TLS12)\b)"
        r"|MaxVersion:\s*tls\.VersionTLS12|ssl-max-ver\s+TLSv1\.2"
        r"|^\s*ssl_protocols\b(?!.*TLSv1\.3)"
        r"|^\s*SSLProtocol\b(?=.*-all)(?!.*TLSv1\.3)",
        "Post-quantum key exchange exists only in TLS 1.3. A service that "
        "cannot negotiate 1.3 cannot be made quantum-safe by configuration.",
        "Enable TLS 1.3.",
    ),
    Rule(
        "KEX-GROUP-PIN", "critical", "key-establishment",
        "Key-exchange group list without a post-quantum hybrid",
        r"(?i:\b(?:ssl_ecdh_curve|ssl_groups|ssl-default-(?:bind|server)-curves"
        r"|tls-groups|ecdhCurve|ecdh_curve|CurvePreferences|set_ecdh_curve"
        r"|SSL(?:_CTX)?_set1_(?:groups|curves)(?:_list)?|jdk\.tls\.namedGroups"
        r"|SSLOpenSSLConfCmd\s+(?:Curves|Groups)|KexAlgorithms|kex_algorithms)\b)"
        r"|^\s*Groups\s*=",
        "An explicit group/KEX list that names only classical algorithms "
        "overrides library defaults and silently disables hybrid key exchange.",
        "Remove the pin to inherit modern defaults, or put the hybrid first: "
        "X25519MLKEM768 (TLS) / mlkem768x25519-sha256 (SSH), keeping classical fallbacks.",
        suppress=re.compile(HYBRID.pattern + r"|(?i:KexAlgorithms\s+[-+^])"),
        window=8, exclusive=True,
    ),
    Rule(
        "DH-WEAK-GROUP", "critical", "key-establishment",
        "Diffie-Hellman groups 22, 23, 24 / FIPS 186-type parameters",
        r"(?i:\bmodp(?:1024s160|2048s224|2048s256)\b"
        r"|\bdh_(?:1024_160|2048_224|2048_256)\b"
        r"|\b(?:dh|pfs|ike)[-_ ]?group\W{0,3}2[234]\b|-dsaparam\b)",
        "US agencies named these groups among the most vulnerable on 30 December "
        "2026 and asked for immediate mitigation. NIST disallows this parameter type.",
        "Remove the group now. Use a hybrid with ML-KEM (RFC 9370 for IKEv2); "
        "a safe-prime group (14 or higher) or P-384 is only a stopgap.",
        exclusive=True,
    ),
    Rule(
        "PQ-DRAFT", "medium", "key-establishment", "Pre-standard Kyber hybrid (draft)",
        r"(?i:x25519[-_]?kyber[-_]?768|kyber[-_]?768[-_]?x25519|p256[-_]?kyber[-_]?768)",
        "Draft Kyber hybrids predate FIPS 203 and have been withdrawn by "
        "browsers and servers; they no longer interoperate.",
        "Replace with X25519MLKEM768.",
        exclusive=True,
    ),
    Rule(
        "PQ-PRESENT", "info", "post-quantum", "Post-quantum algorithm",
        r"(?i:(?<![a-z])ml[-_]?kem(?:[-_]?(?:512|768|1024))?|x25519mlkem768"
        r"|secp(?:256|384)r1mlkem(?:768|1024)|mlkem768x25519|sntrup761"
        r"|(?<![a-z])ml[-_]?dsa(?:[-_]?(?:44|65|87))?|slh[-_]?dsa|sphincs"
        r"|dilithium|(?<![a-z])kyber|(?<![a-z])fn[-_]?dsa|falcon[-_]?(?:512|1024)"
        r"|liboqs|oqs[-_]?provider|frodokem|hss[-_/ ]?lms)"
        r"|\bXMSS\b|\bHQC\b|\bX-?Wing\b",
        "Post-quantum or hybrid cryptography is referenced here.",
        "Confirm it is a standardized parameter set (ML-KEM-768+, ML-DSA-44+), "
        "used as a hybrid where appropriate, and actually negotiated at runtime.",
    ),
    Rule(
        "TLS12-SUITE", "medium", "protocol", "TLS 1.2 cipher suites (classical key exchange)",
        r"\b(?:ECDHE|DHE|EDH|ECDH)-(?:RSA|ECDSA|DSS)-[A-Z0-9-]+"
        r"|\bTLS_(?:ECDHE|DHE|ECDH|DH)_(?:RSA|ECDSA|DSS)_WITH_\w+",
        "Every TLS 1.2 session uses classical key exchange. Acceptable as a "
        "fallback, but sessions that negotiate 1.2 can be recorded and decrypted later.",
        "Keep TLS 1.3 with a hybrid group as the preferred path, measure how "
        "much traffic still lands on TLS 1.2, and plan to retire it.",
        exclusive=True,
    ),
    Rule(
        "RSA-ENC", "critical", "key-establishment", "RSA encryption / key transport",
        r"RSA[-_]?OAEP|RSAES|\bRSA1_5\b|RSA/ECB/|RSA_PKCS1_(?:OAEP_)?PADDING"
        r"|\bpublicEncrypt\b|\bprivateDecrypt\b|(?:En|De)cryptOAEP"
        r"|(?:En|De)cryptPKCS1v15|padding\.OAEP|PKCS1_OAEP"
        r"|Cipher\.getInstance\(\s*\"RSA|TLS_RSA_WITH_|RSAEncryptionPadding"
        r"|(?i:rsa[-_]?(?:encrypt|decrypt|wrap|unwrap)\b)",
        "Secrets wrapped or transported with RSA can be recorded now and "
        "decrypted once a quantum computer exists.",
        "Wrap with a symmetric KMS key (AES-256), or use a hybrid KEM. "
        "Tag ciphertexts with an algorithm identifier.",
    ),
    Rule(
        "KEX-CLASSICAL", "critical", "key-establishment",
        "Classical key agreement (ECDH / X25519 / DH)",
        r"(?i:\becdhe?\b|ecdh[-_]es|createECDH|diffie[-_ ]?hellman"
        r"|createDiffieHellman|\bx25519\b|\bx448\b|curve25519|\becies\b"
        r"|\bffdhe\d{4}\b|\bmodp\d{3,4}\b|\bDH[-_]?(?:1024|2048|3072|4096)\b"
        r"|KeyAgreement\.getInstance|\bECDHE[-_](?:RSA|ECDSA)\b|\bDHE[-_]RSA\b)",
        "Classical key agreement. Sessions and data protected by it can be "
        "recorded now and decrypted later.",
        FIX_KEX,
        suppress=HYBRID,
    ),
    Rule(
        "RSA-SIG", "high", "signature", "RSA signatures",
        r"\bRS(?:256|384|512)\b|\bPS(?:256|384|512)\b"
        r"|(?i:sha\d*with(?:rsa)|sha\d+WithRSAEncryption|rsassa|rsa[-_]pss"
        r"|(?:Sign|Verify)PKCS1v15|(?:Sign|Verify)PSS|\bssh-rsa\b"
        r"|rsa-sha2-(?:256|512)|padding\.PSS|PKCS1v15\(\))",
        "RSA signatures are forgeable with a quantum computer. Not "
        "retroactive, but long-lived signatures and trust anchors are exposed.",
        FIX_SIG,
    ),
    Rule(
        "RSA-KEY", "high", "public-key", "RSA keys",
        r"(?i:rsa\.GenerateKey|rsa\.generate_private_key|RSA\.generate\("
        r"|generateKeyPair(?:Sync)?\(\s*['\"]rsa|getInstance\(\s*\"RSA\""
        r"|openssl\s+genrsa|-newkey\s+rsa|ssh-keygen[^\n]*-t\s+rsa"
        r"|\bRSA[-_ ]?(?:1024|2048|3072|4096|8192)\b"
        r"|BEGIN RSA (?:PRIVATE|PUBLIC) KEY|RSACryptoServiceProvider"
        r"|RSA\.Create\(|RSAKeyGenParameterSpec|\bmodulusLength\b"
        r"|\brsa:(?:2048|3072|4096)\b|RSA_generate_key|EVP_PKEY_RSA\b"
        r"|key[-_ ]?type\W+rsa\b)",
        "RSA at any key size is broken by Shor's algorithm; larger keys do not help. "
        "NIST deprecates it after 2028 and plans to disallow it after 2032.",
        "Identify whether this key encrypts (urgent) or signs (plan), then "
        "replace per that use. Avoid creating new long-lived RSA keys.",
    ),
    Rule(
        "ECDSA", "high", "signature", "ECDSA signatures",
        r"(?i:\becdsa\b|ecdsa[-_]sha2|ecdsa-with-|sha\d+withecdsa)"
        r"|\bES(?:256K?|384|512)\b",
        "ECDSA is forgeable with a quantum computer. NIST disallows signing on "
        "curves under 384 bits (P-256, ES256) after 2027 and deprecates P-384 "
        "and larger after 2028.",
        FIX_SIG_SMALL,
    ),
    Rule(
        "EDDSA", "high", "signature", "EdDSA signatures (Ed25519 / Ed448)",
        r"(?i:\bed25519\b|\bed448\b|\beddsa\b|\bssh-ed25519\b)",
        "EdDSA is forgeable with a quantum computer. NIST deprecates Ed25519 now "
        "and disallows signing with it after 2027; Ed448 is deprecated after 2028.",
        FIX_SIG_SMALL,
    ),
    Rule(
        "EC-SMALL", "high", "public-key", "Elliptic curves under 384 bits",
        r"(?i:\bsecp(?:224|256)[rk]1\b|\bprime256v1\b|\bP-(?:224|256)\b"
        r"|\bnistp(?:224|256)\b|elliptic\.P(?:224|256)\b"
        r"|ec\.SECP(?:224|256)[RK]1\b|\bbrainpoolP(?:224|256|320)[rt]1\b)",
        "US agencies asked on 30 December 2026 for prime-field curves other than "
        "P-384 and P-521 to be replaced quickly, for reasons that do not depend on "
        "a quantum computer. NIST disallows curves under 384 bits after 2027.",
        "Key agreement: move to a hybrid with ML-KEM-768 (urgent). Signatures: "
        "move to ML-DSA-65; P-384 is only a stopgap. Do not create new keys here.",
        suppress=HYBRID,
    ),
    Rule(
        "EC-KEY", "high", "public-key", "Elliptic-curve keys / named curves",
        r"(?i:\bsecp(?:384|521)r1\b|\bP-(?:384|521)\b|\bnistp(?:384|521)\b"
        r"|elliptic\.P(?:384|521)\b|ec\.SECP(?:384|521)R1\b"
        r"|generateKeyPair(?:Sync)?\(\s*['\"]ec['\"]|getInstance\(\s*\"EC\""
        r"|BEGIN EC PRIVATE KEY|openssl\s+ecparam|EVP_PKEY_EC\b|ECDsa\.Create"
        r"|\bnamedCurve\b|\bbrainpoolP(?:384|512)[rt]1\b)",
        "All elliptic-curve schemes are broken by Shor's algorithm, whatever the "
        "curve. NIST deprecates P-384 and larger after 2028.",
        "Identify whether the key is used for key agreement (urgent) or "
        "signatures (plan) and replace per that use.",
        suppress=HYBRID,
    ),
    Rule(
        "DSA", "critical", "signature", "DSA",
        r"(?<![A-Za-z_\-])DSA(?![A-Za-z_\-])|\bssh-dss\b"
        r"|(?i:dsa\.generate|getInstance\(\s*\"DSA\")",
        "US agencies named DSA among the most vulnerable algorithms on 30 December "
        "2026 and asked for immediate mitigation. NIST disallows DSA signing.",
        "Stop signing with DSA and remove DSA keys now. Use ML-DSA-65; keep DSA "
        "only to verify old signatures where unavoidable.",
    ),
    Rule(
        "PAIRING", "critical", "signature", "Pairing-based crypto (BLS / BN curves)",
        r"(?i:\bbls12[-_]?381\b|\bbn254\b|\balt_bn128\b|\bbls[-_]?signatures?\b)",
        "US agencies named pairing-based cryptography among the most vulnerable on "
        "30 December 2026 and asked for immediate mitigation (BLS signatures, KZG "
        "commitments, Groth16 proofs). It also falls to Shor's algorithm.",
        "Map what it protects, isolate or add defence in depth now, and move to "
        "hash-based constructions. Do not start new designs on it.",
    ),
    Rule(
        "WEAK-HASH", "medium", "hash", "MD5 / SHA-1 / MD4",
        r"(?i:\bmd5\b|\bsha-?1\b|hashlib\.sha1|\bmd4\b)",
        "Broken or deprecated classically. Not a quantum finding, but fix it "
        "in the same pass.",
        "Use SHA-256 or SHA-384.",
    ),
    Rule(
        "WEAK-CIPHER", "medium", "symmetric", "3DES / RC4 / DES / ECB mode",
        r"(?i:\b3des\b|des-ede3|tripledes|\bdesede\b|\brc4\b|\bdes-cbc\b"
        r"|aes[-_]?(?:128|192|256)[-_]?ecb|AES/ECB)",
        "Deprecated classically. Not a quantum finding, but fix it in the same pass.",
        "Use AES-256-GCM or ChaCha20-Poly1305.",
    ),
    Rule(
        "AES-128", "low", "symmetric", "AES-128",
        r"(?i:\baes[-_]?128|\bA128(?:GCM|KW|CBC)|AES_128_)",
        "Acceptable under NIST guidance; not permitted by CNSA 2.0. Grover's "
        "algorithm reduces the margin in theory.",
        "Prefer AES-256 for new work and for long-lived data.",
    ),
    Rule(
        "FIXED-SIZE", "low", "agility", "Fixed-size key or signature storage",
        r"(?i:\b(?:sig(?:nature)?|pub(?:lic)?_?key|pubkey|shared_?secret)\w*"
        r"\s*(?:\[|:\s*\[u8;\s*)(?:32|33|48|64|65|72|96|256|384|512)\s*\]"
        r"|\b(?:signature|sig|public_key|pubkey|pub_key)\w*\s+"
        r"(?:var)?(?:binary|char)\s*\(\s*\d{1,3}\s*\))",
        "Sized for classical keys or signatures. Post-quantum keys and "
        "signatures are 1 to 50 KB.",
        "Use variable-length storage and store an algorithm identifier alongside.",
    ),
]

# Named "most vulnerable" in the US government statement of 30 December 2026.
IMMEDIATE_RULES = {"DSA", "PAIRING", "DH-WEAK-GROUP"}

LIMITATIONS = [
    "Pattern matching on names: it does not prove an algorithm is used, and it "
    "misses crypto chosen by library defaults.",
    "Runtime negotiation is invisible: check the negotiated TLS group and SSH "
    "KEX against live endpoints.",
    "Infrastructure is out of scope: CDN, load balancer, service mesh, VPN, "
    "KMS/HSM key types, managed databases.",
    "Dependencies, compiled binaries and vendor products are not inspected.",
    "Findings in tests and documentation are listed but usually do not "
    "reflect production behaviour.",
]


def classify_context(rel_path):
    parts = [p.lower() for p in rel_path.replace("\\", "/").split("/")]
    name = parts[-1]
    ext = os.path.splitext(name)[1]
    if any(p in TEST_PARTS for p in parts[:-1]) or re.search(
            r"(?:^test_|_test\.|\.test\.|\.spec\.|_spec\.)", name):
        return "test"
    if ext in DOC_EXTS or any(p in DOC_PARTS for p in parts[:-1]) \
            or name.startswith(("readme", "changelog", "license")):
        return "docs"
    if ext in CONFIG_EXTS or ext in CERT_EXTS or ext in (".key", ".pub") \
            or name in CONFIG_NAMES or name.startswith(".env") \
            or name.startswith("dockerfile"):
        return "config"
    return "code"


def is_binary(chunk):
    return b"\x00" in chunk


def iter_files(root, excludes, max_size):
    if os.path.isfile(root):
        yield root, os.path.basename(root)
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fn in sorted(filenames):
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root)
            ext = os.path.splitext(fn)[1].lower()
            if fn in SKIP_FILES or ext in SKIP_EXTS or fn.endswith(".min.js") \
                    or fn.endswith(".min.css"):
                continue
            if any(fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(fn, g) for g in excludes):
                continue
            try:
                if os.path.islink(full) or os.path.getsize(full) > max_size:
                    continue
            except OSError:
                continue
            yield full, rel


def snippet(line, limit=110):
    s = " ".join(line.strip().split())
    if len(s) > limit:
        s = s[: limit - 3] + "..."
    return s


def block_end(lines, idx, max_extra):
    """Last line index of a bracketed list that opens on lines[idx]."""
    depth = 0
    for j in range(idx, min(len(lines), idx + 1 + max_extra)):
        seg = lines[j][:2000]
        depth += sum(seg.count(c) for c in "{[(") - sum(seg.count(c) for c in "}])")
        if depth <= 0:
            return j
    return min(len(lines) - 1, idx + max_extra)


def scan_text(rel, text, context, per_rule_cap=25):
    findings = []
    overflow = Counter()
    counts = Counter()
    lines = text.splitlines()
    covered_until = -1      # lines inside a group list already judged as a whole
    for idx, raw in enumerate(lines):
        line = raw[:2000]
        if not line.strip():
            continue
        in_covered_block = idx <= covered_until
        pq_only = in_covered_block
        for rule in RULES:
            if pq_only and rule.id != "PQ-PRESENT":
                continue
            m = rule.pattern.search(line)
            if not m:
                continue
            if rule.suppress is not None:
                hay = line
                if rule.window:
                    last = block_end(lines, idx, rule.window)
                    hay = "\n".join(l[:2000] for l in lines[idx: last + 1])
                    covered_until = max(covered_until, last)
                if rule.suppress.search(hay):
                    if rule.exclusive:
                        # A group list that already includes a hybrid (or only
                        # edits the defaults): do not report its classical entries.
                        pq_only = True
                    continue
            counts[rule.id] += 1
            if counts[rule.id] > per_rule_cap:
                overflow[rule.id] += 1
            else:
                findings.append({
                    "rule": rule.id,
                    "severity": rule.severity,
                    "category": rule.category,
                    "algorithm": rule.algorithm,
                    "file": rel.replace("\\", "/"),
                    "line": idx + 1,
                    "context": context,
                    "match": m.group(0)[:60],
                    "evidence": snippet(line),
                    "why": rule.why,
                    "fix": rule.fix,
                })
            if rule.exclusive:
                break
    return findings, overflow


def inspect_cert(full, rel, context):
    """Use the local openssl binary, if present, to read a certificate's algorithms."""
    try:
        out = subprocess.run(
            ["openssl", "x509", "-in", full, "-noout", "-text"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5,
        ).stdout.decode("utf-8", "replace")
    except Exception:
        return []
    sig = re.search(r"Signature Algorithm:\s*(\S+)", out)
    pub = re.search(r"Public Key Algorithm:\s*(\S+)", out)
    if not sig and not pub:
        return []
    desc = "signed with %s, public key %s" % (
        sig.group(1) if sig else "?", pub.group(1) if pub else "?")
    pq = bool(re.search(r"(?i)ml-?dsa|slh-?dsa|mldsa|slhdsa", desc))
    return [{
        "rule": "CERT",
        "severity": "info" if pq else "high",
        "category": "post-quantum" if pq else "signature",
        "algorithm": "X.509 certificate (%s)" % (sig.group(1) if sig else "unknown"),
        "file": rel.replace("\\", "/"),
        "line": 1,
        "context": context,
        "match": "BEGIN CERTIFICATE",
        "evidence": desc,
        "why": ("Post-quantum certificate." if pq else
                "Certificate uses a quantum-vulnerable signature or key. Roots "
                "and intermediates with long validity are the priority."),
        "fix": ("Confirm clients can validate it." if pq else
                "Track the CA's post-quantum roadmap; move internal PKI to "
                "ML-DSA or hybrid; use hash-based signatures for long-lived roots."),
    }]


def scan(root, excludes, max_size, use_openssl):
    findings, overflow_total = [], Counter()
    files_scanned = 0
    have_openssl = use_openssl and shutil.which("openssl") is not None
    for full, rel in iter_files(root, excludes, max_size):
        try:
            with open(full, "rb") as fh:
                head = fh.read(8192)
                if is_binary(head):
                    continue
                data = head + fh.read()
        except OSError:
            continue
        files_scanned += 1
        text = data.decode("utf-8", "replace")
        context = classify_context(rel)
        f, o = scan_text(rel, text, context)
        findings.extend(f)
        overflow_total.update(o)
        ext = os.path.splitext(rel)[1].lower()
        if have_openssl and ext in CERT_EXTS and "BEGIN CERTIFICATE" in text:
            findings.extend(inspect_cert(full, rel, context))
    findings.sort(key=lambda x: (SEV_RANK[x["severity"]],
                                 x["context"] in ("test", "docs"),
                                 x["file"], x["line"]))
    return findings, overflow_total, files_scanned, have_openssl


def summarize(findings):
    live = [f for f in findings if f["context"] in ("code", "config")]
    by_sev = {s: 0 for s in SEVERITIES}
    by_sev_all = {s: 0 for s in SEVERITIES}
    for f in findings:
        by_sev_all[f["severity"]] += 1
    for f in live:
        by_sev[f["severity"]] += 1
    algos = defaultdict(lambda: {"count": 0, "files": set(), "severity": "info",
                                 "category": ""})
    for f in findings:
        a = algos[f["algorithm"]]
        a["count"] += 1
        a["files"].add(f["file"])
        a["category"] = f["category"]
        if SEV_RANK[f["severity"]] < SEV_RANK[a["severity"]]:
            a["severity"] = f["severity"]
    pq_present = any(f["category"] == "post-quantum" and f["context"] in ("code", "config")
                     for f in findings)
    immediate = sorted({f["algorithm"] for f in live
                        if f.get("rule") in IMMEDIATE_RULES})
    kex = any(f["severity"] == "critical" and f.get("rule") not in IMMEDIATE_RULES
              for f in live)
    if immediate:
        verdict = ("NOT READY. Found algorithms that US agencies asked to mitigate "
                   "immediately (30 December 2026): %s. Remove or isolate these first."
                   % "; ".join(immediate))
        if kex:
            verdict += (" Classical-only key establishment was also found; recorded "
                        "traffic or data is exposed to harvest-now-decrypt-later.")
    elif by_sev["critical"]:
        verdict = ("NOT READY. Classical-only key establishment was found in code or "
                   "configuration. Recorded traffic or data is exposed to "
                   "harvest-now-decrypt-later. Fix these first.")
    elif by_sev["high"]:
        verdict = ("PARTIAL. No classical-only key establishment was named in code or "
                   "configuration, but quantum-vulnerable signatures or keys are in "
                   "use. Plan their migration and verify key exchange at runtime.")
    elif pq_present:
        verdict = ("GOOD SIGNAL. Post-quantum algorithms are referenced and no "
                   "classical public-key use was named. Verify what is negotiated "
                   "at runtime.")
    else:
        verdict = ("UNKNOWN. No public-key cryptography is named in this tree, so "
                   "the choice is made by library or infrastructure defaults. "
                   "Verify at runtime.")
    return {
        "by_severity_code_and_config": by_sev,
        "by_severity_all": by_sev_all,
        "post_quantum_present": pq_present,
        "verdict": verdict,
        "algorithms": [
            {"algorithm": k, "category": v["category"], "worst_severity": v["severity"],
             "occurrences": v["count"], "files": len(v["files"])}
            for k, v in sorted(algos.items(),
                               key=lambda kv: (SEV_RANK[kv[1]["severity"]], -kv[1]["count"]))
        ],
    }


def md_escape(s):
    return s.replace("|", "\\|").replace("`", "'")


def render_md(root, findings, overflow, files_scanned, summary, have_openssl,
              max_findings):
    out = []
    out.append("# Post-quantum readiness scan")
    out.append("")
    out.append("- Root: `%s`" % root)
    out.append("- Generated: %s by pqc_scan %s" % (
        datetime.datetime.now().strftime("%Y-%m-%d %H:%M"), VERSION))
    out.append("- Files scanned: %d" % files_scanned)
    out.append("")
    out.append("## Verdict")
    out.append("")
    out.append(summary["verdict"])
    out.append("")
    out.append("## Summary")
    out.append("")
    out.append("| Severity | Code and config | Including tests and docs |")
    out.append("|---|---|---|")
    for s in SEVERITIES:
        out.append("| %s | %d | %d |" % (
            s, summary["by_severity_code_and_config"][s], summary["by_severity_all"][s]))
    out.append("")
    if summary["algorithms"]:
        out.append("## Algorithms seen")
        out.append("")
        out.append("| Algorithm | Category | Worst severity | Occurrences | Files |")
        out.append("|---|---|---|---|---|")
        for a in summary["algorithms"]:
            out.append("| %s | %s | %s | %d | %d |" % (
                md_escape(a["algorithm"]), a["category"], a["worst_severity"],
                a["occurrences"], a["files"]))
        out.append("")
    out.append("## Findings")
    out.append("")
    shown = 0
    for sev in SEVERITIES:
        group = [f for f in findings if f["severity"] == sev]
        if not group:
            continue
        out.append("### %s" % SEV_TITLES[sev])
        out.append("")
        seen_rules = []
        for f in group:
            if f["rule"] not in seen_rules:
                seen_rules.append(f["rule"])
        for rid in seen_rules:
            rows = [f for f in group if f["rule"] == rid]
            first = rows[0]
            out.append("**%s** (`%s`, %d found)" % (first["algorithm"]
                       if rid != "CERT" else "X.509 certificates", rid, len(rows)))
            out.append("")
            out.append("- Why: %s" % first["why"])
            out.append("- Fix: %s" % first["fix"])
            out.append("")
            out.append("| Location | Context | Evidence |")
            out.append("|---|---|---|")
            for f in rows:
                if shown >= max_findings:
                    break
                out.append("| `%s:%d` | %s | `%s` |" % (
                    f["file"], f["line"], f["context"], md_escape(f["evidence"])))
                shown += 1
            extra = overflow.get(rid, 0)
            if extra:
                out.append("")
                out.append("_Plus %d more occurrences in files that exceeded the "
                           "per-file cap._" % extra)
            out.append("")
    if not findings:
        out.append("No cryptographic names were matched.")
        out.append("")
    if shown >= max_findings and len(findings) > shown:
        out.append("_Output truncated at %d rows of %d. Use `--format json` for "
                   "everything, or raise `--max-findings`._" % (shown, len(findings)))
        out.append("")
    out.append("## What this scan cannot see")
    out.append("")
    for lim in LIMITATIONS:
        out.append("- %s" % lim)
    if not have_openssl:
        out.append("- Certificate files were not inspected (openssl not found or disabled).")
    out.append("")
    out.append("## Next checks")
    out.append("")
    out.append("```bash")
    out.append("openssl version && openssl list -kem-algorithms | grep -i mlkem")
    out.append("openssl s_client -connect HOST:443 -groups X25519MLKEM768 </dev/null 2>/dev/null | grep -i 'group'")
    out.append("ssh -Q kex | grep -E 'mlkem|sntrup'; ssh -v HOST exit 2>&1 | grep 'kex: algorithm'")
    out.append("```")
    out.append("")
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Inventory cryptography in a source tree and flag what is "
                    "quantum-vulnerable.")
    ap.add_argument("path", help="File or directory to scan")
    ap.add_argument("--format", choices=["md", "json"], default="md")
    ap.add_argument("--output", "-o", help="Write to this file instead of stdout")
    ap.add_argument("--fail-on", choices=SEVERITIES[:-1],
                    help="Exit 1 if code or config has a finding at or above this severity")
    ap.add_argument("--exclude", action="append", default=[],
                    help="Glob to skip (repeatable), matched against relative path or file name")
    ap.add_argument("--max-file-size", type=int, default=1_000_000,
                    help="Skip files larger than this many bytes (default 1,000,000)")
    ap.add_argument("--max-findings", type=int, default=300,
                    help="Maximum rows in markdown output (default 300)")
    ap.add_argument("--no-openssl", action="store_true",
                    help="Do not call the local openssl binary to inspect certificate files")
    args = ap.parse_args(argv)

    root = os.path.abspath(args.path)
    if not os.path.exists(root):
        sys.stderr.write("pqc_scan: path not found: %s\n" % root)
        return 2

    findings, overflow, files_scanned, have_openssl = scan(
        root, args.exclude, args.max_file_size, not args.no_openssl)
    summary = summarize(findings)

    if args.format == "json":
        doc = {
            "tool": "pqc_scan",
            "version": VERSION,
            "generated_at": datetime.datetime.now(datetime.timezone.utc)
                                    .strftime("%Y-%m-%dT%H:%M:%SZ"),
            "root": root,
            "files_scanned": files_scanned,
            "summary": summary,
            "findings": findings,
            "capped_occurrences": dict(overflow),
            "limitations": LIMITATIONS,
        }
        text = json.dumps(doc, indent=2, ensure_ascii=False)
    else:
        text = render_md(root, findings, overflow, files_scanned, summary,
                         have_openssl, args.max_findings)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        sys.stderr.write("pqc_scan: wrote %s (%d findings, %d files scanned)\n" % (
            args.output, len(findings), files_scanned))
    else:
        sys.stdout.write(text + "\n")

    if args.fail_on:
        threshold = SEV_RANK[args.fail_on]
        gate = any(SEV_RANK[f["severity"]] <= threshold
                   and f["context"] in ("code", "config") for f in findings)
        return 1 if gate else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
