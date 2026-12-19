r"""Tang 5 tinh lai khi Tang 4 xong (Tang 4 chay bat dong bo, sau bao cao tinh).

Chay: .\venv\Scripts\python.exe -m unittest tests.test_layer4_rearbitrate
"""
import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scanner.family_arbiter import add_family_c, arbitrate  # noqa: E402
from web.layer4_jobs import Layer4Jobs, rearbitrate_callback  # noqa: E402

TH = {"A": (0.60, 0.85), "B": (0.50, 0.75), "C": (0.50, 0.75)}
CLEAN_L1 = {"probabilities": {"Benign": 95.0, "Adware": 1.0, "Banking": 2.0, "SMS": 1.0, "Riskware": 1.0}}
BAD_L1 = {"probabilities": {"Benign": 5.0, "Adware": 5.0, "Banking": 80.0, "SMS": 5.0, "Riskware": 5.0}}
LOW_B = {"available": True, "score": 0.1, "evidence": []}


def fam_c(score, caps=("sms_send",)):
    return {"available": True, "score": score, "partial": False,
            "evidence": [{"capability": c, "weight": 0.5, "count": 1} for c in caps], "notes": []}


def first_pass(layer1=CLEAN_L1, family_b=LOW_B):
    with mock.patch("scanner.family_arbiter.load_thresholds", lambda path=None: (TH, False, {})):
        return arbitrate(layer1, family_b, None, thresholds=TH)


def with_c(arb, layer4, **kw):
    with mock.patch("scanner.family_arbiter.load_thresholds", lambda path=None: (TH, False, {})):
        return add_family_c(arb, layer4, **kw)


class AddFamilyCTests(unittest.TestCase):
    def test_first_pass_has_c_absent(self):
        arb = first_pass()
        self.assertEqual(arb["level"], "safe")
        self.assertEqual(arb["families_absent"], ["C"])
        self.assertFalse(arb["tampered"])

    def test_quiet_layer4_keeps_safe_and_c_present(self):
        out = with_c(first_pass(), fam_c(0.0, ()))
        self.assertEqual(out["level"], "safe")
        self.assertEqual(out["families_absent"], [])
        c = [f for f in out["families"] if f["key"] == "C"][0]
        self.assertTrue(c["available"])
        self.assertTrue(out["layer4_included"])
        self.assertEqual([f["key"] for f in out["families"]], ["A", "B", "C"])

    def test_strong_behaviour_alone_raises_to_warning(self):
        out = with_c(first_pass(), fam_c(0.9))
        self.assertEqual(out["level"], "warning")
        self.assertEqual(out["families_over"], ["C"])
        self.assertIn("sms_send", out["capabilities"])

    def test_static_and_dynamic_agree_gives_danger(self):
        arb = first_pass(BAD_L1)
        self.assertEqual(arb["families_over"], ["A"])
        out = with_c(arb, fam_c(0.6))
        self.assertEqual(out["level"], "danger")
        self.assertEqual(out["families_over"], ["A", "C"])

    def test_input_not_mutated(self):
        arb = first_pass()
        before = json.dumps(arb, sort_keys=True)
        with_c(arb, fam_c(0.9))
        self.assertEqual(json.dumps(arb, sort_keys=True), before)

    def test_unavailable_layer4_stays_absent(self):
        out = with_c(first_pass(), {"available": False, "score": None, "notes": ["Hook chưa sẵn sàng"]})
        self.assertEqual(out["families_absent"], ["C"])

    def test_incomplete_analysis_never_safe(self):
        arb = first_pass()
        arb["analysis_incomplete"] = True
        self.assertEqual(with_c(arb, fam_c(0.0, ()))["level"], "unknown")
        self.assertEqual(with_c(first_pass(), fam_c(0.0, ()), analysis_incomplete=True)["level"], "unknown")

    def test_context_delta_applies_to_c(self):
        arb = first_pass()
        arb["context_delta"] = 0.1
        c = [f for f in with_c(arb, fam_c(0.45))["families"] if f["key"] == "C"][0]
        self.assertEqual((c["raw_score"], c["score"]), (0.45, 0.55))
        self.assertTrue(c["over"])


class JobsOnCompleteTests(unittest.TestCase):
    def setUp(self):
        f = tempfile.NamedTemporaryFile(suffix=".apk", delete=False)
        f.write(b"PK apk")
        f.close()
        self.addCleanup(os.unlink, f.name)
        self.path, self.sha = f.name, hashlib.sha256(b"PK apk").hexdigest()

    def drive(self, on_complete, report_status="completed"):
        rep = {"layer": 4, "status": report_status, "sha256": self.sha, "dynamic_available": 1,
               "hooks_ready": True, "events": [], "event_count": 0, "truncated": False}

        class Res:
            returncode, stdout = 0, json.dumps(rep)
        statuses = {}
        with mock.patch("web.layer4_jobs.threading.Thread"):
            jobs = Layer4Jobs('["connector"]', statuses, environ={})
        task = jobs.submit(self.path, self.sha, on_complete=on_complete)
        items = [jobs.pending.get_nowait()]

        def get(*a, **k):
            if not items:
                raise RuntimeError("stop")
            return items.pop()
        with mock.patch("web.layer4_jobs.subprocess.run", lambda cmd, **k: Res()), \
                mock.patch.object(jobs.pending, "get", get):
            with self.assertRaises(RuntimeError):
                jobs.work()
        return statuses[task]

    def test_extra_fields_merged(self):
        seen = []
        st = self.drive(lambda state: seen.append(state["family_c"]) or {"arbiter": {"level": "safe"}})
        self.assertEqual(st["status"], "completed")
        self.assertEqual(st["arbiter"], {"level": "safe"})
        self.assertTrue(seen and seen[0]["available"])

    def test_callback_error_keeps_layer4_result(self):
        st = self.drive(lambda state: 1 / 0)
        self.assertEqual(st["status"], "completed")
        self.assertIn("ZeroDivisionError", st["rearbitrate_error"])

    def test_called_on_failed_run_without_family_c(self):
        called = []
        st = self.drive(lambda state: called.append(state), report_status="device_unavailable")
        self.assertEqual(st["status"], "error")
        st = self.drive(lambda state: called.append(state), report_status="not_launched")
        self.assertEqual(st["status"], "no_data")
        self.assertEqual([("family_c" in s) for s in called], [False, False])


class AppRearbitrateTests(unittest.TestCase):
    def test_builds_both_cards(self):
        tang5 = {"label": "Benign", "risk_level": "Thấp", "p_malicious": 0.01, "confidence": 0.99,
                 "layers_present": ["L1", "L2", "L3"], "evidence_by_layer": {"L4": ["Tang 4: khong co bao cao dong"]},
                 "layer_errors": [], "reason": "", "era_biased": False, "error": None}
        result = {"arbiter": first_pass(), "tang5": tang5}
        cb = rearbitrate_callback(result)
        result["arbiter"]["level"] = "changed-later"      # ban sao: lan quet sau khong anh huong
        with mock.patch("scanner.family_arbiter.load_thresholds", lambda path=None: (TH, False, {})):
            out = cb({"family_c": fam_c(0.0, ()), "report": {"event_count": 3}})
        self.assertEqual(out["arbiter"]["level"], "safe")
        self.assertEqual(out["arbiter"]["families_absent"], [])
        self.assertIn("L4", out["tang5"]["layers_present"])
        self.assertTrue(out["tang5"]["l4_family_only"])
        self.assertIn("0.00, 3 su kien", out["tang5"]["evidence_by_layer"]["L4"][0])
        self.assertEqual(out["tang5"]["label"], "Benign")
        self.assertEqual(tang5["layers_present"], ["L1", "L2", "L3"])
        with mock.patch("scanner.family_arbiter.load_thresholds", lambda path=None: (TH, False, {})):
            out = cb({})                                  # thieu du lieu dong: ho C vang mat, khong thanh 0
        self.assertEqual(out["arbiter"]["families_absent"], ["C"])
        self.assertEqual(out["tang5"]["layers_present"], ["L1", "L2", "L3"])


if __name__ == "__main__":
    unittest.main()
