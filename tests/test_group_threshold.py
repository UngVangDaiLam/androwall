"""Trang thai 'Ma doc, chua xac dinh loai' cua Tang 1 (nguong chon tren OOF)."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scanner import detect_and_classify as dc  # noqa: E402


class GroupThresholdTests(unittest.TestCase):
    def test_benign_has_no_group_status(self):
        self.assertIsNone(dc.group_status("Benign", 40.0, 0.86))

    def test_low_confidence_malware_is_undetermined(self):
        self.assertEqual(dc.group_status("SMS", 85.9, 0.86), "undetermined")

    def test_confident_malware_is_determined(self):
        self.assertEqual(dc.group_status("Banking", 86.0, 0.86), "determined")

    def test_no_threshold_always_determined(self):
        self.assertEqual(dc.group_status("RAT", 10.0, None), "determined")

    def test_load_threshold_file(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "t.json")
            Path(p).write_text(json.dumps({"threshold": 0.86}), encoding="utf-8")
            self.assertEqual(dc.load_group_threshold(p), 0.86)
            Path(p).write_text(json.dumps({"threshold": 1.5}), encoding="utf-8")
            self.assertIsNone(dc.load_group_threshold(p))
            Path(p).write_text("{hong", encoding="utf-8")
            self.assertIsNone(dc.load_group_threshold(p))
        self.assertIsNone(dc.load_group_threshold(os.path.join(ROOT, "khong_co.json")))

    def test_deployed_threshold_file_is_valid(self):
        self.assertIsNotNone(dc.load_group_threshold())


if __name__ == "__main__":
    unittest.main()
