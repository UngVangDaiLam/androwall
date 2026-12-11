import csv
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import layer4_to_family_c as m  # noqa: E402

SHA_A = "a" * 64
SHA_B = "b" * 64


def run(sha, driver="monkey", frida="on", score=0.4, available=True, time="2026-12-10T10:00:00",
        outcome="report", label="benign", **kw):
    r = {"key": "%s_%s_%s" % (sha[:16], driver, frida), "sample": sha[:8] + ".apk", "sha256": sha,
         "label": label, "driver": driver, "frida": frida, "time": time, "outcome": outcome,
         "status": "completed", "available": available, "score": score, "capabilities": ["sms_send"]}
    r.update(kw)
    return r


def write_jsonl(d, rows):
    Path(d).mkdir(parents=True, exist_ok=True)
    (Path(d) / "results.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")


class BuildTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_picks_only_selected_config(self):
        write_jsonl(self.d / "b1", [run(SHA_A, "monkey", "on", 0.3), run(SHA_A, "agent", "on", 0.9),
                                    run(SHA_A, "monkey", "off", 0.7)])
        t = m.build(m.read_batch(self.d / "b1"), "monkey", "on")
        self.assertEqual(list(t), [SHA_A])
        self.assertEqual(t[SHA_A]["score_c"], 0.3)
        t = m.build(m.read_batch(self.d / "b1"), "agent", "on")
        self.assertEqual(t[SHA_A]["score_c"], 0.9)

    def test_latest_run_wins_across_dirs(self):
        write_jsonl(self.d / "b1", [run(SHA_A, score=0.2, time="2026-12-10T09:00:00")])
        write_jsonl(self.d / "b2", [run(SHA_A, score=0.6, time="2026-12-10T11:00:00")])
        rows = m.read_batch(self.d / "b2") + m.read_batch(self.d / "b1")
        self.assertEqual(m.build(rows, "monkey", "on")[SHA_A]["score_c"], 0.6)

    def test_unusable_run_is_absent_not_clean(self):
        write_jsonl(self.d / "b1", [run(SHA_A, score=None, available=False, status="no_events"),
                                    run(SHA_B, outcome="connector_error")])
        t = m.build(m.read_batch(self.d / "b1"), "monkey", "on")
        self.assertNotIn(SHA_B, t)                    # loi bo ket noi: khong co dong
        self.assertEqual(t[SHA_A]["score_c"], "")      # vang mat, khong phai 0
        self.assertFalse(t[SHA_A]["available"])

    def test_out_of_range_score_rejected(self):
        write_jsonl(self.d / "b1", [run(SHA_A, score=1.7)])
        self.assertEqual(m.build(m.read_batch(self.d / "b1"), "monkey", "on")[SHA_A]["score_c"], "")

    def test_per_sample_csv_fallback(self):
        d = self.d / "b1"
        d.mkdir()
        with open(d / "per_sample.csv", "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=["sample", "sha256", "label", "driver", "frida", "status",
                                              "available", "score", "capabilities", "anti_suspected", "outcome"])
            w.writeheader()
            w.writerow({"sample": "x.apk", "sha256": SHA_A, "label": "malicious", "driver": "monkey",
                        "frida": "on", "status": "completed", "available": "True", "score": "0.55",
                        "capabilities": "sms_send overlay", "anti_suspected": "False", "outcome": "report"})
        t = m.build(m.read_batch(d), "monkey", "on")
        self.assertEqual(t[SHA_A]["score_c"], 0.55)
        self.assertEqual(t[SHA_A]["capabilities"], "sms_send overlay")

    def test_written_file_is_read_by_fusion_table(self):
        """Dau-cuoi: file ghi ra phai duoc fusion_common.load_table doc thanh cot c."""
        write_jsonl(self.d / "b1", [run(SHA_A, score=0.42), run(SHA_B, score=None, available=False)])
        out = self.d / "family_c_scores.csv"
        m.write(m.build(m.read_batch(self.d / "b1"), "monkey", "on"), out)
        oof = self.d / "oof.csv"
        with open(oof, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["sha256", "package_name", "label", "fold", "p_Benign", "p_SMS"])
            w.writerow([SHA_A, "p.a", "Benign", 1, 0.9, 0.1])
            w.writerow([SHA_B, "p.b", "SMS", 2, 0.1, 0.9])
        sys.path.insert(0, str(ROOT / "scanner"))
        from scanner import fusion_common
        t = fusion_common.load_table(str(oof), None, str(out)).set_index("sha256")
        self.assertAlmostEqual(float(t.loc[SHA_A, "c"]), 0.42)
        self.assertTrue(t["c"].isna()[SHA_B])

    def test_main_dry_run_does_not_write(self):
        write_jsonl(self.d / "b1", [run(SHA_A)])
        out = self.d / "fc.csv"
        self.assertEqual(m.main([str(self.d / "b1"), "--out", str(out), "--oof", str(self.d / "none.csv")]), 0)
        self.assertFalse(out.exists())
        self.assertEqual(m.main([str(self.d / "b1"), "--out", str(out), "--write",
                                 "--oof", str(self.d / "none.csv")]), 0)
        self.assertTrue(out.exists())

    def test_main_reports_missing_config(self):
        write_jsonl(self.d / "b1", [run(SHA_A, "agent", "off")])
        self.assertEqual(m.main([str(self.d / "b1"), "--out", str(self.d / "fc.csv")]), 2)


if __name__ == "__main__":
    unittest.main()
