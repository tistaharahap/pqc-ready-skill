"""The command line: output formats, the --fail-on gate and exit codes."""

import io
import json
import os
import shutil
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout

from tests.helpers import SCANNER, TreeTestCase, pqc_scan


class CliTest(TreeTestCase):
    def run_main(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = pqc_scan.main([self.tmp, "--no-openssl"] + list(args))
        return code, out.getvalue(), err.getvalue()

    def test_markdown_report(self):
        self.write("src/a.py", "k = rsa.generate_private_key(65537, 2048)\n")
        code, out, _ = self.run_main()
        self.assertEqual(code, 0)
        self.assertIn("# Post-quantum readiness scan", out)
        self.assertIn("## Verdict", out)
        self.assertIn("PARTIAL", out)
        self.assertIn("`src/a.py:1`", out)
        self.assertIn("## What this scan cannot see", out)
        self.assertIn("Certificate files were not inspected", out)

    def test_markdown_escapes_table_cells(self):
        self.write("src/a.py", "x = 'a|b' if hashlib.md5(`y`) else 0\n")
        _, out, _ = self.run_main()
        row = [l for l in out.splitlines() if l.startswith("| `src/a.py:1`")][0]
        self.assertIn("a\\|b", row)
        self.assertNotIn("md5(`y`)", row)

    def test_markdown_truncation_note(self):
        self.write("src/a.py", "".join("h%d = hashlib.md5(x)\n" % i for i in range(5)))
        _, out, _ = self.run_main("--max-findings", "2")
        self.assertIn("Output truncated at 2 rows of 5", out)

    def test_no_findings_message(self):
        self.write("src/a.py", "print('hello')\n")
        _, out, _ = self.run_main()
        self.assertIn("No cryptographic names were matched.", out)
        self.assertIn("UNKNOWN", out)

    def test_json_report(self):
        self.write("conf/nginx.conf", "ssl_ecdh_curve X25519:prime256v1;\n")
        code, out, _ = self.run_main("--format", "json")
        self.assertEqual(code, 0)
        doc = json.loads(out)
        self.assertEqual(doc["tool"], "pqc_scan")
        self.assertEqual(doc["version"], pqc_scan.VERSION)
        self.assertEqual(doc["files_scanned"], 1)
        self.assertEqual(doc["findings"][0]["rule"], "KEX-GROUP-PIN")
        self.assertEqual(doc["summary"]["by_severity_code_and_config"]["critical"], 1)
        self.assertRegex(doc["generated_at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertTrue(doc["limitations"])

    def test_output_file(self):
        self.write("src/a.py", "hashlib.md5(x)\n")
        dest = os.path.join(self.tmp, "report.json")
        code, out, err = self.run_main("--format", "json", "-o", dest)
        self.assertEqual((code, out), (0, ""))
        self.assertIn("wrote", err)
        with open(dest, encoding="utf-8") as fh:
            self.assertEqual(len(json.load(fh)["findings"]), 1)

    def test_fail_on_gate(self):
        self.write("src/a.py", "k = rsa.generate_private_key(65537, 2048)\n")  # high
        self.assertEqual(self.run_main("--fail-on", "critical")[0], 0)
        self.assertEqual(self.run_main("--fail-on", "high")[0], 1)
        self.assertEqual(self.run_main("--fail-on", "low")[0], 1)

    def test_fail_on_ignores_tests_and_docs(self):
        self.write("tests/test_a.py", "crypto.publicEncrypt(pub, buf)\n")
        self.write("README.md", "We use RSA-OAEP today.\n")
        self.assertEqual(self.run_main("--fail-on", "low")[0], 0)

    def test_info_only_never_fails(self):
        self.write("src/a.py", "alg = 'ML-KEM-768'\n")
        self.assertEqual(self.run_main("--fail-on", "low")[0], 0)

    def test_missing_path(self):
        err = io.StringIO()
        with redirect_stderr(err):
            code = pqc_scan.main([os.path.join(self.tmp, "nope")])
        self.assertEqual(code, 2)
        self.assertIn("path not found", err.getvalue())

    def test_runs_as_a_script(self):
        self.write("src/a.py", "crypto.publicEncrypt(pub, buf)\n")
        proc = subprocess.run(
            [sys.executable, SCANNER, self.tmp, "--fail-on", "critical", "--no-openssl"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(proc.returncode, 1)
        self.assertIn(b"NOT READY", proc.stdout)


@unittest.skipUnless(shutil.which("openssl"), "openssl not installed")
class CertificateTest(TreeTestCase):
    def make_cert(self, rel, *keyargs):
        key = os.path.join(self.tmp, "k.pem")
        cert = os.path.join(self.tmp, rel)
        os.makedirs(os.path.dirname(cert), exist_ok=True)
        proc = subprocess.run(
            ["openssl", "req", "-x509", "-nodes", "-days", "1", "-subj", "/CN=test",
             "-keyout", key, "-out", cert] + list(keyargs),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if proc.returncode != 0:
            self.skipTest("openssl cannot make this certificate: %s" % proc.stderr[-200:])
        os.remove(key)
        return cert

    def cert_findings(self):
        findings, _, _, have = pqc_scan.scan(self.tmp, [], 10**6, True)
        self.assertTrue(have)
        return [f for f in findings if f["rule"] == "CERT"]

    def test_classical_certificate_is_high(self):
        self.make_cert("certs/server.pem", "-newkey", "ec",
                       "-pkeyopt", "ec_paramgen_curve:prime256v1")
        found = self.cert_findings()
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["severity"], "high")
        self.assertIn("ecdsa", found[0]["evidence"].lower())

    def test_ml_dsa_certificate_is_info(self):
        self.make_cert("certs/pq.pem", "-newkey", "mldsa65")
        found = self.cert_findings()
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["severity"], "info")


if __name__ == "__main__":
    unittest.main()
