"""Walking a source tree: what is scanned, skipped, and how it is classified."""

import os
import unittest

from tests.helpers import TreeTestCase, pqc_scan


class ClassifyContextTest(unittest.TestCase):
    def test_contexts(self):
        cases = {
            "src/server.go": "code",
            "app/crypto.py": "code",
            "tests/test_crypto.py": "test",
            "pkg/tls_test.go": "test",
            "web/app.spec.ts": "test",
            "src/fixtures/keys.py": "test",
            "README.md": "docs",
            "docs/setup.txt": "docs",
            "docs/guide.py": "docs",
            "CHANGELOG": "docs",
            "deploy/nginx.conf": "config",
            "etc/ssh/sshd_config": "config",
            "Dockerfile": "config",
            "Dockerfile.prod": "config",
            ".env.local": "config",
            "certs/server.pem": "config",
            "k8s/values.yaml": "config",
            "win\\path\\app.py": "code",
        }
        for path, expected in cases.items():
            with self.subTest(path=path):
                self.assertEqual(pqc_scan.classify_context(path), expected)


class IterFilesTest(TreeTestCase):
    def rels(self, excludes=(), max_size=1_000_000):
        return sorted(rel.replace(os.sep, "/") for _, rel in
                      pqc_scan.iter_files(self.tmp, list(excludes), max_size))

    def test_skips_dirs_files_and_extensions(self):
        self.write("src/app.py", "x")
        self.write("node_modules/lib/index.js", "x")
        self.write(".git/config", "x")
        self.write("vendor/github.com/x/y.go", "x")
        self.write("package-lock.json", "{}")
        self.write("static/app.min.js", "x")
        self.write("img/logo.png", "x")
        self.write("tools/pqc_scan.py", "x")
        self.assertEqual(self.rels(), ["src/app.py"])

    def test_excludes_by_path_and_name(self):
        self.write("src/app.py", "x")
        self.write("src/gen/out.py", "x")
        self.write("third_party/lib.c", "x")
        self.assertEqual(self.rels(["third_party/*", "out.py"]), ["src/app.py"])

    def test_skips_large_files(self):
        self.write("small.py", "x")
        self.write("big.py", "x" * 2000)
        self.assertEqual(self.rels(max_size=1000), ["small.py"])

    @unittest.skipUnless(hasattr(os, "symlink"), "symlinks not available")
    def test_skips_symlinks(self):
        target = self.write("real.py", "x")
        try:
            os.symlink(target, os.path.join(self.tmp, "link.py"))
        except (OSError, NotImplementedError):
            self.skipTest("cannot create symlinks here")
        self.assertEqual(self.rels(), ["real.py"])

    def test_single_file_root(self):
        path = self.write("one.py", "x")
        self.assertEqual([rel for _, rel in pqc_scan.iter_files(path, [], 10**6)],
                         ["one.py"])


class ScanTest(TreeTestCase):
    def scan(self):
        return pqc_scan.scan(self.tmp, [], 1_000_000, False)

    def test_scan_counts_and_sorts(self):
        self.write("src/b.py", "h = hashlib.md5(x)\n")
        self.write("src/a.py", "k = rsa.generate_private_key(65537, 2048)\n")
        self.write("tests/test_a.py", "crypto.publicEncrypt(pub, buf)\n")
        self.write("conf/nginx.conf", "ssl_ecdh_curve X25519:prime256v1;\n")
        findings, overflow, files, have_openssl = self.scan()
        self.assertEqual(files, 4)
        self.assertFalse(have_openssl)
        self.assertEqual(sum(overflow.values()), 0)
        order = [(f["severity"], f["context"], f["file"]) for f in findings]
        self.assertEqual(order, [
            ("critical", "config", "conf/nginx.conf"),
            ("critical", "test", "tests/test_a.py"),
            ("high", "code", "src/a.py"),
            ("medium", "code", "src/b.py"),
        ])

    def test_binary_files_are_skipped(self):
        self.write("blob.dat", b"\x00\x01md5 RSA-OAEP", mode="wb")
        self.write("ok.py", "hashlib.md5(x)\n")
        findings, _, files, _ = self.scan()
        self.assertEqual(files, 1)
        self.assertEqual([f["file"] for f in findings], ["ok.py"])

    def test_invalid_utf8_does_not_crash(self):
        self.write("latin.py", b"# caf\xe9\nh = hashlib.md5(x)\n", mode="wb")
        findings, _, files, _ = self.scan()
        self.assertEqual(files, 1)
        self.assertEqual(findings[0]["line"], 2)

    def test_empty_tree(self):
        findings, _, files, _ = self.scan()
        self.assertEqual((findings, files), ([], 0))


class SummarizeTest(unittest.TestCase):
    @staticmethod
    def f(severity, context="code", category="x", algorithm="A"):
        return {"severity": severity, "context": context, "category": category,
                "algorithm": algorithm, "file": "a", "line": 1}

    def test_verdicts(self):
        s = pqc_scan.summarize
        self.assertTrue(s([self.f("critical")])["verdict"].startswith("NOT READY"))
        self.assertTrue(s([self.f("high")])["verdict"].startswith("PARTIAL"))
        pq = self.f("info", category="post-quantum")
        self.assertTrue(s([pq])["verdict"].startswith("GOOD SIGNAL"))
        self.assertTrue(s([])["verdict"].startswith("UNKNOWN"))

    def test_tests_and_docs_do_not_drive_the_verdict(self):
        summary = pqc_scan.summarize([self.f("critical", context="test"),
                                      self.f("critical", context="docs")])
        self.assertTrue(summary["verdict"].startswith("UNKNOWN"))
        self.assertEqual(summary["by_severity_code_and_config"]["critical"], 0)
        self.assertEqual(summary["by_severity_all"]["critical"], 2)

    def test_algorithm_table_keeps_worst_severity(self):
        summary = pqc_scan.summarize([self.f("low", algorithm="X"),
                                      self.f("high", algorithm="X"),
                                      self.f("medium", algorithm="Y")])
        algos = {a["algorithm"]: a for a in summary["algorithms"]}
        self.assertEqual(algos["X"]["worst_severity"], "high")
        self.assertEqual(algos["X"]["occurrences"], 2)
        self.assertEqual(summary["algorithms"][0]["algorithm"], "X")


if __name__ == "__main__":
    unittest.main()
