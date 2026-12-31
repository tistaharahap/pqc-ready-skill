"""Each rule fires on what it is meant to catch and stays quiet otherwise."""

import unittest

from tests.helpers import pqc_scan, rules_for


class RuleDetectionTest(unittest.TestCase):
    CASES = [
        # (rule, line that must trigger it)
        ("TLS-LEGACY", "ctx.minimum_version = ssl.TLSVersion.TLSv1"),
        ("TLS-LEGACY", "MinVersion: tls.VersionTLS10,"),
        ("TLS-LEGACY", "ssl_protocols SSLv3 TLSv1.3;"),
        ("TLS-NO-13", "MaxVersion: tls.VersionTLS12,"),
        ("TLS-NO-13", "ssl_protocols TLSv1.2;"),
        ("TLS-NO-13", "SSLProtocol -all +TLSv1.2"),
        ("KEX-GROUP-PIN", "ssl_ecdh_curve X25519:prime256v1;"),
        ("KEX-GROUP-PIN", "KexAlgorithms curve25519-sha256"),
        ("KEX-GROUP-PIN", "Groups = X25519:P-256"),
        ("DH-WEAK-GROUP", "ike=aes256-sha256-modp2048s256"),
        ("DH-WEAK-GROUP", "set pfs group24"),
        ("DH-WEAK-GROUP", "dh-group 22"),
        ("PQ-DRAFT", "groups: x25519_kyber768"),
        ("PQ-PRESENT", "alg = 'ML-KEM-768'"),
        ("PQ-PRESENT", "signer = MLDSA65()"),
        ("PQ-PRESENT", "use slh-dsa for the root"),
        ("TLS12-SUITE", "ciphers ECDHE-RSA-AES256-GCM-SHA384"),
        ("TLS12-SUITE", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"),
        ("RSA-ENC", "ct = key.encrypt(msg, padding.OAEP(mgf=m, algorithm=h, label=None))"),
        ("RSA-ENC", "crypto.publicEncrypt(pub, buf)"),
        ("RSA-ENC", 'Cipher.getInstance("RSA/ECB/PKCS1Padding")'),
        ("KEX-CLASSICAL", "const ecdh = crypto.createECDH('prime256v1')"),
        ("KEX-CLASSICAL", "shared = X25519PrivateKey.generate()  # x25519"),
        ("KEX-CLASSICAL", "group: ffdhe2048"),
        ("RSA-SIG", "jwt.encode(payload, key, algorithm='RS256')"),
        ("RSA-SIG", "HostKeyAlgorithms ssh-rsa"),
        ("RSA-KEY", "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)"),
        ("RSA-KEY", "openssl genrsa -out key.pem 4096"),
        ("RSA-KEY", "-----BEGIN RSA PRIVATE KEY-----"),
        ("ECDSA", "token = jwt.encode(p, k, algorithm='ES256')"),
        ("ECDSA", "ecdsa-sha2-nistp256 AAAA"),
        ("EDDSA", "ssh-keygen -t ed25519"),
        ("EC-SMALL", "curve = elliptic.P256()"),
        ("EC-SMALL", "wallet uses secp256k1"),
        ("EC-SMALL", "ec.generate_private_key(ec.SECP256R1())"),
        ("EC-KEY", "curve = elliptic.P384()"),
        ("EC-KEY", "ec.generate_private_key(ec.SECP384R1())"),
        ("DSA", 'KeyPairGenerator.getInstance("DSA")'),
        ("PAIRING", "from py_ecc import bls12_381"),
        ("WEAK-HASH", "digest = hashlib.md5(data).hexdigest()"),
        ("WEAK-HASH", "h = hashlib.sha1(data)"),
        ("WEAK-CIPHER", "cipher = DES3.new(key)  # 3des"),
        ("WEAK-CIPHER", 'Cipher.getInstance("AES/ECB/PKCS5Padding")'),
        ("AES-128", "enc: A128GCM"),
        ("AES-128", "cipher = 'aes-128-gcm'"),
        ("FIXED-SIZE", "signature: [u8; 64],"),
        ("FIXED-SIZE", "public_key varbinary(32) NOT NULL"),
    ]

    def test_each_rule_triggers(self):
        for rule, line in self.CASES:
            with self.subTest(rule=rule, line=line):
                self.assertIn(rule, rules_for(line))

    def test_every_rule_has_a_case(self):
        covered = {rule for rule, _ in self.CASES}
        self.assertEqual(covered, {r.id for r in pqc_scan.RULES})

    def test_rule_metadata_is_complete(self):
        ids = [r.id for r in pqc_scan.RULES]
        self.assertEqual(len(ids), len(set(ids)), "rule ids must be unique")
        for r in pqc_scan.RULES:
            with self.subTest(rule=r.id):
                self.assertIn(r.severity, pqc_scan.SEVERITIES)
                self.assertTrue(r.why and r.fix and r.algorithm and r.category)

    def test_clean_lines_produce_nothing(self):
        for line in [
            "aes256 = AESGCM(key)  # AES-256-GCM",
            "digest = hashlib.sha256(data).hexdigest()",
            "ssl_protocols TLSv1.3;",
            "MinVersion: tls.VersionTLS13,",
            "def describe(): return 'hello world'",
            "chacha20poly1305 for transport",
        ]:
            with self.subTest(line=line):
                self.assertEqual(rules_for(line), [])


class December2026PriorityTest(unittest.TestCase):
    """Severities follow the US government statement of 30 December 2026."""

    def severities(self, line):
        findings, _ = pqc_scan.scan_text("a.conf", line, "config")
        return {f["rule"]: f["severity"] for f in findings}

    def test_immediate_tier_is_critical(self):
        for line in ["HostKeyAlgorithms ssh-dss", "curve: bn254",
                     "curve: bls12-381", "esp=aes256-modp1024s160"]:
            with self.subTest(line=line):
                self.assertIn("critical", self.severities(line).values())

    def test_small_and_large_curves_are_told_apart(self):
        self.assertEqual(self.severities("curve: secp256r1"), {"EC-SMALL": "high"})
        self.assertEqual(self.severities("curve: secp384r1"), {"EC-KEY": "high"})

    def test_safe_prime_groups_are_not_called_weak(self):
        for line in ["dh-group 14", "ike=aes256-sha256-modp2048", "set pfs group20",
                     "dh-group 2", "dh-group 220"]:
            with self.subTest(line=line):
                self.assertNotIn("DH-WEAK-GROUP", self.severities(line))

    def test_verdict_names_the_immediate_algorithms(self):
        findings, _ = pqc_scan.scan_text("a.conf", "HostKeyAlgorithms ssh-dss", "config")
        verdict = pqc_scan.summarize(findings)["verdict"]
        self.assertIn("NOT READY", verdict)
        self.assertIn("DSA", verdict)
        self.assertNotIn("key establishment", verdict)


class HybridSuppressionTest(unittest.TestCase):
    def test_group_list_with_hybrid_first_is_not_critical(self):
        rules = rules_for("ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;",
                          rel="nginx.conf", context="config")
        self.assertNotIn("KEX-GROUP-PIN", rules)
        self.assertNotIn("KEX-CLASSICAL", rules)
        self.assertNotIn("EC-KEY", rules)
        self.assertNotIn("EC-SMALL", rules)
        self.assertIn("PQ-PRESENT", rules)

    def test_ssh_kex_with_mlkem_is_not_critical(self):
        rules = rules_for("KexAlgorithms mlkem768x25519-sha256,curve25519-sha256",
                          rel="sshd_config", context="config")
        self.assertNotIn("KEX-GROUP-PIN", rules)
        self.assertIn("PQ-PRESENT", rules)

    def test_ssh_kex_that_edits_defaults_is_not_pinned(self):
        for line in ["KexAlgorithms -diffie-hellman-group1-sha1",
                     "KexAlgorithms +curve25519-sha256",
                     "KexAlgorithms ^mlkem768x25519-sha256"]:
            with self.subTest(line=line):
                self.assertNotIn("KEX-GROUP-PIN",
                                 rules_for(line, rel="sshd_config", context="config"))

    def test_multiline_go_curve_preferences(self):
        classical = (
            "cfg := &tls.Config{\n"
            "    CurvePreferences: []tls.CurveID{\n"
            "        tls.X25519,\n"
            "        tls.CurveP256,\n"
            "    },\n"
            "}\n"
        )
        hybrid = classical.replace("tls.X25519,\n", "tls.X25519MLKEM768,\n        tls.X25519,\n")
        self.assertIn("KEX-GROUP-PIN", rules_for(classical, rel="srv.go"))
        hybrid_rules = rules_for(hybrid, rel="srv.go")
        self.assertNotIn("KEX-GROUP-PIN", hybrid_rules)
        self.assertNotIn("KEX-CLASSICAL", hybrid_rules)
        self.assertIn("PQ-PRESENT", hybrid_rules)

    def test_classical_pin_is_reported_once_per_line(self):
        findings, _ = pqc_scan.scan_text(
            "nginx.conf", "ssl_ecdh_curve X25519:prime256v1;", "config")
        self.assertEqual([f["rule"] for f in findings], ["KEX-GROUP-PIN"])
        self.assertEqual(findings[0]["severity"], "critical")

    def test_draft_kyber_is_not_also_reported_as_present(self):
        self.assertEqual(rules_for("groups: x25519_kyber768"), ["PQ-DRAFT"])


class FindingShapeTest(unittest.TestCase):
    def test_finding_fields(self):
        findings, _ = pqc_scan.scan_text(
            "src/a.py", "x = 1\n\nkey = rsa.generate_private_key(65537, 2048)\n", "code")
        f = findings[0]
        self.assertEqual(f["file"], "src/a.py")
        self.assertEqual(f["line"], 3)
        self.assertEqual(f["severity"], "high")
        self.assertEqual(f["context"], "code")
        for key in ("rule", "category", "algorithm", "match", "evidence", "why", "fix"):
            self.assertTrue(f[key], key)

    def test_windows_paths_are_normalised(self):
        findings, _ = pqc_scan.scan_text("src\\a.py", "hashlib.md5(x)", "code")
        self.assertEqual(findings[0]["file"], "src/a.py")

    def test_long_evidence_is_truncated(self):
        line = "h = hashlib.md5(x)  # " + "y" * 300
        findings, _ = pqc_scan.scan_text("a.py", line, "code")
        self.assertLessEqual(len(findings[0]["evidence"]), 110)
        self.assertTrue(findings[0]["evidence"].endswith("..."))

    def test_per_rule_cap_counts_overflow(self):
        text = "\n".join("h%d = hashlib.md5(x)" % i for i in range(30))
        findings, overflow = pqc_scan.scan_text("a.py", text, "code", per_rule_cap=25)
        self.assertEqual(len(findings), 25)
        self.assertEqual(overflow["WEAK-HASH"], 5)


if __name__ == "__main__":
    unittest.main()
