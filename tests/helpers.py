import importlib.util
import os
import shutil
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCANNER = os.path.join(ROOT, "skills", "pqc-ready", "scripts", "pqc_scan.py")


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


pqc_scan = load_module("pqc_scan", SCANNER)


class TreeTestCase(unittest.TestCase):
    """Gives each test an empty temporary directory to build a source tree in."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pqc-scan-test-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def write(self, rel, content, mode="w"):
        path = os.path.join(self.tmp, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, mode) as fh:
            fh.write(content)
        return path


def rules_for(text, rel="app/main.py", context="code"):
    findings, _ = pqc_scan.scan_text(rel, text, context)
    return [f["rule"] for f in findings]
