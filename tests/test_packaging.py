"""Metadata checks and the bundles that package.sh builds for Claude."""

import json
import os
import shutil
import subprocess
import tempfile
import unittest
import zipfile

from tests.helpers import ROOT, load_module

validate = load_module("validate_plugin", os.path.join(ROOT, "tools", "validate_plugin.py"))


class MetadataTest(unittest.TestCase):
    def test_repository_metadata_is_valid(self):
        self.assertEqual(validate.check(), [])

    def test_release_tag_must_match_version(self):
        with open(os.path.join(ROOT, ".claude-plugin", "plugin.json")) as fh:
            version = json.load(fh)["version"]
        self.assertEqual(validate.check("v" + version), [])
        self.assertTrue(validate.check("v999.0.0"))

    def test_frontmatter_parser(self):
        fm = validate.frontmatter("---\nname: a-b\ndescription: \"x y\"\n---\nbody")
        self.assertEqual(fm, {"name": "a-b", "description": "x y"})
        self.assertIsNone(validate.frontmatter("no front matter"))


@unittest.skipUnless(shutil.which("bash") and shutil.which("zip"), "needs bash and zip")
class PackageTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Build from a copy so the test never touches the working tree's dist/.
        cls.tmp = tempfile.mkdtemp(prefix="pqc-package-test-")
        cls.src = os.path.join(cls.tmp, "src")
        shutil.copytree(ROOT, cls.src, ignore=shutil.ignore_patterns(
            ".git", "dist", "__pycache__", "*.pyc"))
        subprocess.run(["bash", os.path.join(cls.src, "package.sh")], check=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        cls.dist = os.path.join(cls.src, "dist")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def names(self, archive):
        with zipfile.ZipFile(os.path.join(self.dist, archive)) as zf:
            return set(zf.namelist())

    def test_plugin_archive_layout(self):
        names = self.names("pqc-ready.plugin")
        manifests = [n for n in names if n.endswith(".claude-plugin/plugin.json")]
        self.assertEqual(manifests, [".claude-plugin/plugin.json"])
        for required in ("skills/pqc-ready/SKILL.md",
                         "skills/pqc-ready/scripts/pqc_scan.py", "LICENSE"):
            self.assertIn(required, names)
        self.assertNotIn(".claude-plugin/marketplace.json", names)
        self.assertFalse(any(n.startswith(("tests/", ".github/", "tools/", "bin/"))
                             for n in names))

    def test_skill_archive_layout(self):
        names = self.names("pqc-ready-skill.zip")
        self.assertIn("pqc-ready/SKILL.md", names)
        self.assertIn("pqc-ready/LICENSE", names)
        self.assertIn("pqc-ready/scripts/pqc_scan.py", names)
        self.assertTrue(all(n.startswith("pqc-ready/") for n in names))
        self.assertFalse(any("__pycache__" in n for n in names))

    def test_checksums(self):
        with open(os.path.join(self.dist, "SHA256SUMS")) as fh:
            listed = sorted(line.split()[-1] for line in fh if line.strip())
        self.assertEqual(listed, ["pqc-ready-skill.zip", "pqc-ready.plugin"])


if __name__ == "__main__":
    unittest.main()
