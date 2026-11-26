import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from scanner import load_rules, mask, scan_path, shannon_entropy

RULES = load_rules(ROOT / "rules.json")


def scan_text(text):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "sample.txt"
        path.write_text(text, encoding="utf-8")
        return scan_path(path, RULES)


class ScannerTests(unittest.TestCase):
    def test_aws_key(self):
        findings = scan_text('aws_key = "AKIAABCDEFGHIJKLMNOP"')
        names = [finding.rule for finding in findings]
        self.assertIn("aws-access-key", names)

    def test_github_token(self):
        findings = scan_text("token: ghp_" + "a" * 36)
        names = [finding.rule for finding in findings]
        self.assertIn("github-token", names)

    def test_private_key(self):
        findings = scan_text("-----BEGIN RSA PRIVATE KEY-----")
        names = [finding.rule for finding in findings]
        self.assertIn("private-key", names)

    def test_clean_file(self):
        findings = scan_text("print('hello world')\nname = 'test'\n")
        self.assertEqual(findings, [])

    def test_mask(self):
        self.assertEqual(mask("1234567890"), "1234**7890")

    def test_entropy(self):
        self.assertGreater(shannon_entropy("aB3xK9mQ2pL7"), 3.0)


if __name__ == "__main__":
    unittest.main()
