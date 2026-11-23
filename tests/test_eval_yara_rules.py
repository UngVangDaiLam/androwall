"""Gan nhan theo thu muc cho scripts/eval_yara_rules.py."""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import eval_yara_rules as Y  # noqa: E402


class LabelTests(unittest.TestCase):
    root = Path("D:/x/raw_apk")

    def test_benign_and_malicious_groups(self):
        self.assertEqual(Y.label_of(self.root / "benign" / "a.apk", self.root), "Benign")
        self.assertEqual(Y.label_of(self.root / "malicious" / "SMS" / "a.apk", self.root), "SMS")
        self.assertEqual(Y.label_of(self.root / "malicious" / "a.apk", self.root), "Malware")

    def test_unlabelled_folders_are_not_malicious(self):
        for rel in (("_cho_kiem_tra", "a.apk"), ("a.apk",), ("khac", "sub", "a.apk")):
            self.assertIsNone(Y.label_of(self.root.joinpath(*rel), self.root), rel)


class MainSkipsUnlabelledTests(unittest.TestCase):
    def test_cho_kiem_tra_not_counted(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for rel in ("benign/b.apk", "malicious/SMS/m.apk", "_cho_kiem_tra/x.apk"):
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_bytes(b"PK")
            out = root / "out.json"
            fake = lambda apk: {"yara_status": "completed",
                                "findings": [{"rule_id": "yara_R"}]}
            with mock.patch("scanner.artifact_scan.scan_artifacts", side_effect=fake), \
                    mock.patch("builtins.print"):
                Y.main([str(root), "--out", str(out)])
            import json
            rep = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(rep["counts"], {"Benign": 1, "SMS": 1})
            self.assertEqual(rep["rules"]["yara_R"]["malicious_n"], 1)
            self.assertEqual(rep["skipped_unlabelled"], [str(Path("_cho_kiem_tra/x.apk"))])


if __name__ == "__main__":
    unittest.main()
